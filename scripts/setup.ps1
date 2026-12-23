# Full Windows Setup Script:
# 1) Downloads latest ggml-org/llama.cpp Windows CUDA binaries into C:\llama-cpp
# 2) Installs scripts, patched Claude Jinja templates, and local MCP servers
# 3) Downloads & indexes official MITRE ATT&CK Enterprise STIX 2.1 data
# 4) Installs Python ML packages (pandas, numpy, pyarrow, scikit-learn)
# 5) Configures ~/.claude (CLAUDE.md, skills, commands, statusLine) and registers MCPs in ~/.claude.json

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$llamaDir = "C:\llama-cpp"
$claudeDir = Join-Path $env:USERPROFILE ".claude"

New-Item -ItemType Directory -Force -Path `
  $llamaDir, "$llamaDir\scripts", "$llamaDir\templates", "$llamaDir\mcp", "$llamaDir\data\mitre", "C:\models", `
  $claudeDir, "$claudeDir\skills", "$claudeDir\commands" | Out-Null

# 1. Copy repo scripts, templates, MCPs
Write-Host "[1/5] Copying scripts, Jinja templates, and MCP servers to $llamaDir..." -ForegroundColor Cyan
Copy-Item "$repoRoot\scripts\*" "$llamaDir\scripts\" -Force
Copy-Item "$repoRoot\templates\*" "$llamaDir\templates\" -Force
Copy-Item "$repoRoot\mcp\*" "$llamaDir\mcp\" -Force

# 2. Download latest llama.cpp Windows CUDA binary + cudart (if not present)
if (-not (Test-Path "$llamaDir\llama-server.exe")) {
  Write-Host "[2/5] Fetching latest ggml-org/llama.cpp Windows CUDA release..." -ForegroundColor Cyan
  $rels = Invoke-RestMethod -Uri "https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=10" -Headers @{"User-Agent"="PowerShell"}
  $rel = $rels | Where-Object { $_.tag_name -match "^b\d+$" } | Select-Object -First 1
  $cudaAsset = $rel.assets | Where-Object { $_.name -match "^llama-.*-bin-win-cuda-13\.\d+-x64\.zip$" } | Select-Object -First 1
  if (-not $cudaAsset) { $cudaAsset = $rel.assets | Where-Object { $_.name -match "^llama-.*-bin-win-cuda-12\.\d+-x64\.zip$" } | Select-Object -First 1 }
  $cudaVer = if ($cudaAsset.name -match "cuda-([0-9\.]+)-x64") { $Matches[1] } else { "12.4" }
  $cudartAsset = $rel.assets | Where-Object { $_.name -eq "cudart-llama-bin-win-cuda-$cudaVer-x64.zip" } | Select-Object -First 1

  $tmp = Join-Path $llamaDir "_tmp_dl"
  New-Item -ItemType Directory -Force -Path $tmp | Out-Null
  curl.exe -L -f -o "$tmp\llama.zip" $cudaAsset.browser_download_url
  curl.exe -L -f -o "$tmp\cudart.zip" $cudartAsset.browser_download_url
  Expand-Archive "$tmp\llama.zip" -DestinationPath $llamaDir -Force
  Expand-Archive "$tmp\cudart.zip" -DestinationPath $llamaDir -Force
  Remove-Item $tmp -Recurse -Force
  Write-Host ("Installed llama.cpp " + $rel.tag_name + " (CUDA " + $cudaVer + ")") -ForegroundColor Green
} else {
  Write-Host "[2/5] llama-server.exe already exists in $llamaDir (skipping download)." -ForegroundColor DarkGray
}

# 3. Install Python ML packages & build official MITRE ATT&CK STIX 2.1 index
Write-Host "[3/5] Installing Python dataset packages & building MITRE ATT&CK STIX index..." -ForegroundColor Cyan
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py -or $py -match "WindowsApps") {
  $py = Get-ChildItem "$env:LOCALAPPDATA\Programs\Python" -Filter "python.exe" -Recurse -Depth 2 -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $py) { throw "Python 3.10+ not found. Install via: winget install Python.Python.3.12" }

& $py -m pip install --quiet pandas numpy pyarrow scikit-learn dpkt

$stixPath = "$llamaDir\data\mitre\enterprise-attack.json"
curl.exe -L -f -sS -o $stixPath "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"

$indexer = @'
import json
from collections import defaultdict

stix_path = r'C:\llama-cpp\data\mitre\enterprise-attack.json'
out_path = r'C:\llama-cpp\data\mitre\attack-index.json'
with open(stix_path, 'r', encoding='utf-8') as f:
    bundle = json.load(f)

objs = bundle.get('objects', [])
by_id = {o['id']: o for o in objs if not o.get('revoked') and not o.get('x_mitre_deprecated')}

ds_names = {o['id']: o.get('name', '') for o in by_id.values() if o.get('type') == 'x-mitre-data-source'}
dc_names = {}
for o in by_id.values():
    if o.get('type') == 'x-mitre-data-component':
        parent = ds_names.get(o.get('x_mitre_data_source_ref', ''), '')
        dc_names[o['id']] = f"{parent}: {o.get('name', '')}" if parent else o.get('name', '')

analytic_dcs = defaultdict(set)
for o in by_id.values():
    if o.get('type') == 'x-mitre-analytic':
        for lr in o.get('x_mitre_log_source_references', []):
            dcref = lr.get('x_mitre_data_component_ref')
            if dcref in dc_names:
                analytic_dcs[o['id']].add(dc_names[dcref])

detstrat_dcs = defaultdict(set)
detstrat_desc = {}
for o in by_id.values():
    if o.get('type') == 'x-mitre-detection-strategy':
        detstrat_desc[o['id']] = o.get('name', '')
        for aref in o.get('x_mitre_analytic_refs', []):
            detstrat_dcs[o['id']].update(analytic_dcs.get(aref, ()))

tech_dcs = defaultdict(set)
tech_det_notes = defaultdict(list)
for o in by_id.values():
    if o.get('type') == 'relationship' and o.get('relationship_type') == 'detects':
        src, tgt = o.get('source_ref'), o.get('target_ref')
        if src in dc_names:
            tech_dcs[tgt].add(dc_names[src])
        elif src in detstrat_dcs:
            tech_dcs[tgt].update(detstrat_dcs[src])
            if src in detstrat_desc:
                tech_det_notes[tgt].append(detstrat_desc[src])

tactics, tactic_by_short, techniques, mitre_version = [], {}, [], 'unknown'
for o in objs:
    if o.get('type') == 'x-mitre-collection':
        mitre_version = o.get('x_mitre_version', mitre_version)
    if o.get('revoked') or o.get('x_mitre_deprecated'):
        continue
    ext_id, url = '', ''
    for ref in o.get('external_references', []):
        if ref.get('source_name') == 'mitre-attack':
            ext_id, url = ref.get('external_id', ''), ref.get('url', '')
            break
    if o.get('type') == 'x-mitre-tactic' and ext_id:
        t = {'id': ext_id, 'name': o.get('name', ''), 'shortname': o.get('x_mitre_shortname', ''), 'description': (o.get('description', '') or '')[:500], 'url': url}
        tactics.append(t)
        tactic_by_short[t['shortname']] = t
    elif o.get('type') == 'attack-pattern' and ext_id:
        phases = [p.get('phase_name', '') for p in o.get('kill_chain_phases', []) if p.get('kill_chain_name') == 'mitre-attack']
        dcs = sorted(set(o.get('x_mitre_data_sources', []) or []) | tech_dcs.get(o['id'], set()))
        det = o.get('x_mitre_detection', '') or ''
        if not det and tech_det_notes.get(o['id']):
            det = 'Detection Strategies: ' + '; '.join(sorted(set(tech_det_notes[o['id']])))
        techniques.append({
            'id': ext_id, 'name': o.get('name', ''), 'is_subtechnique': bool(o.get('x_mitre_is_subtechnique', False)),
            'tactics': phases, 'platforms': o.get('x_mitre_platforms', []), 'data_sources': dcs,
            'description': (o.get('description', '') or '')[:1200], 'detection': det[:1000], 'url': url,
        })

tactics.sort(key=lambda x: x['id'])
techniques.sort(key=lambda x: x['id'])
for tech in techniques:
    tech['tactic_ids'] = [tactic_by_short[s]['id'] for s in tech['tactics'] if s in tactic_by_short]

with open(out_path, 'w', encoding='utf-8') as f:
    json.dump({'version': mitre_version, 'tactics_count': len(tactics), 'techniques_count': len(techniques), 'tactics': tactics, 'techniques': techniques}, f, ensure_ascii=False)
print(f'MITRE ATT&CK v{mitre_version} index built: {len(tactics)} tactics, {len(techniques)} techniques')
'@
$indexer | & $py -

# 4. Install Claude skills, commands, CLAUDE.md, and statusLine settings
Write-Host "[4/5] Installing Claude skills, commands, and statusLine..." -ForegroundColor Cyan
Copy-Item "$repoRoot\claude\CLAUDE.md" "$claudeDir\CLAUDE.md" -Force
Copy-Item "$repoRoot\claude\settings.json" "$claudeDir\settings.json" -Force
Copy-Item "$repoRoot\claude\commands\*" "$claudeDir\commands\" -Force
Copy-Item "$repoRoot\claude\skills\*" "$claudeDir\skills\" -Recurse -Force

# 5. Register local-web & mitre-ids MCP servers in ~/.claude.json
Write-Host "[5/5] Registering local-web and mitre-ids MCP servers in ~/.claude.json..." -ForegroundColor Cyan
$node = (Get-Command node -ErrorAction SilentlyContinue).Source
if (-not $node) { $node = "C:\Program Files\nodejs\node.exe" }
if (-not (Test-Path $node)) { throw "Node.js not found. Install via: winget install OpenJS.NodeJS.LTS" }

& $node -e "
const fs = require('fs');
const path = require('path');
const p = path.join(process.env.USERPROFILE, '.claude.json');
const data = fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, 'utf8')) : {};
if (!data.mcpServers || typeof data.mcpServers !== 'object') data.mcpServers = {};
data.mcpServers['local-web'] = { type: 'stdio', command: process.execPath, args: ['C:\\llama-cpp\\mcp\\local-web-mcp.mjs'] };
data.mcpServers['mitre-ids'] = { type: 'stdio', command: process.execPath, args: ['C:\\llama-cpp\\mcp\\mitre-ids-mcp.mjs'] };
fs.writeFileSync(p, JSON.stringify(data, null, 2), 'utf8');
console.log('Registered MCP servers:', Object.keys(data.mcpServers).join(', '));
"

Write-Host "`nSetup complete! Next: run .\scripts\download-models.ps1 to download GGUF models, then launch C:\llama-cpp\scripts\Model-Sec.bat" -ForegroundColor Green
