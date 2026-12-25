import glob
import json
import os
import socket
import sys
from collections import Counter
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

MITRE_INDEX_PATH = os.environ.get('MITRE_INDEX_PATH', r'C:\llama-cpp\data\mitre\attack-index.json')


def _open_pcap_reader(fp):
    import dpkt
    magic = fp.read(4)
    fp.seek(0)
    if magic == b'\x0a\x0d\x0d\x0a':
        return dpkt.pcapng.Reader(fp)
    return dpkt.pcap.Reader(fp)


def _iter_pcap_files(path: str):
    if os.path.isdir(path):
        files = sorted(glob.glob(os.path.join(path, '*.pcap')) + glob.glob(os.path.join(path, '*.pcapng')))
        if not files:
            raise FileNotFoundError(f'No .pcap or .pcapng files found in directory: {path}')
        return files
    if os.path.isfile(path):
        return [path]
    raise FileNotFoundError(f'Path not found: {path}')


def _parse_packet(buf: bytes):
    import dpkt
    eth = dpkt.ethernet.Ethernet(buf)
    vlan_id = 0
    if hasattr(eth, 'vlan_tags') and eth.vlan_tags:
        vlan_id = int(eth.vlan_tags[-1].id)
    elif hasattr(eth, 'tag') and eth.tag:
        vlan_id = int(eth.tag)

    data = eth.data
    if isinstance(data, dpkt.arp.ARP):
        return {'l3': 'ARP', 'proto': 'ARP', 'vlan': vlan_id, 'src_ip': socket.inet_ntoa(data.spa), 'dst_ip': socket.inet_ntoa(data.tpa), 'src_port': 0, 'dst_port': 0, 'tcp_flags': 0}

    if isinstance(data, dpkt.ip.IP):
        src_ip = socket.inet_ntoa(data.src)
        dst_ip = socket.inet_ntoa(data.dst)
        l4 = data.data
        pnum = data.p
    elif isinstance(data, dpkt.ip6.IP6):
        src_ip = socket.inet_ntop(socket.AF_INET6, data.src)
        dst_ip = socket.inet_ntop(socket.AF_INET6, data.dst)
        l4 = data.data
        pnum = data.nxt
    else:
        return {'l3': f'ETH_{hex(eth.type)}', 'proto': 'OTHER', 'vlan': vlan_id, 'src_ip': '', 'dst_ip': '', 'src_port': 0, 'dst_port': 0, 'tcp_flags': 0}

    if isinstance(l4, dpkt.tcp.TCP):
        return {'l3': 'IP', 'proto': 'TCP', 'vlan': vlan_id, 'src_ip': src_ip, 'dst_ip': dst_ip, 'src_port': int(l4.sport), 'dst_port': int(l4.dport), 'tcp_flags': int(l4.flags)}
    if isinstance(l4, dpkt.udp.UDP):
        return {'l3': 'IP', 'proto': 'UDP', 'vlan': vlan_id, 'src_ip': src_ip, 'dst_ip': dst_ip, 'src_port': int(l4.sport), 'dst_port': int(l4.dport), 'tcp_flags': 0}
    if pnum in (1, 58):
        return {'l3': 'IP', 'proto': 'ICMP', 'vlan': vlan_id, 'src_ip': src_ip, 'dst_ip': dst_ip, 'src_port': 0, 'dst_port': 0, 'tcp_flags': 0}
    return {'l3': 'IP', 'proto': f'IP_{pnum}', 'vlan': vlan_id, 'src_ip': src_ip, 'dst_ip': dst_ip, 'src_port': 0, 'dst_port': 0, 'tcp_flags': 0}


def inspect_pcap(path: str, max_packets: int = 200000):
    files = _iter_pcap_files(path)
    total_size_mb = round(sum(os.path.getsize(f) for f in files) / (1024 * 1024), 3)
    proto_counts = Counter()
    vlan_counts = Counter()
    src_ips = Counter()
    dst_ips = Counter()
    dst_ports = Counter()
    tcp_flag_counts = Counter()
    lengths = []
    samples = []
    first_ts = None
    last_ts = None
    pkt_count = 0
    truncated = False

    for fpath in files:
        with open(fpath, 'rb') as fp:
            reader = _open_pcap_reader(fp)
            for ts, buf in reader:
                if pkt_count >= max_packets:
                    truncated = True
                    break
                pkt_count += 1
                plen = len(buf)
                lengths.append(plen)
                if first_ts is None or ts < first_ts:
                    first_ts = ts
                if last_ts is None or ts > last_ts:
                    last_ts = ts
                try:
                    p = _parse_packet(buf)
                except Exception:
                    proto_counts['MALFORMED'] += 1
                    continue
                proto_counts[p['proto']] += 1
                vlan_counts[p['vlan']] += 1
                if p['src_ip']:
                    src_ips[p['src_ip']] += 1
                if p['dst_ip']:
                    dst_ips[p['dst_ip']] += 1
                if p['dst_port']:
                    dst_ports[f"{p['proto']}/{p['dst_port']}"] += 1
                if p['proto'] == 'TCP':
                    fl = p['tcp_flags']
                    if fl & 0x02: tcp_flag_counts['SYN'] += 1
                    if fl & 0x10: tcp_flag_counts['ACK'] += 1
                    if fl & 0x01: tcp_flag_counts['FIN'] += 1
                    if fl & 0x04: tcp_flag_counts['RST'] += 1
                    if fl & 0x08: tcp_flag_counts['PSH'] += 1
                    if fl & 0x20: tcp_flag_counts['URG'] += 1
                if len(samples) < 8:
                    samples.append({
                        'ts': round(float(ts), 6),
                        'len': plen,
                        'vlan': p['vlan'],
                        'proto': p['proto'],
                        'src': f"{p['src_ip']}:{p['src_port']}" if p['src_port'] else p['src_ip'],
                        'dst': f"{p['dst_ip']}:{p['dst_port']}" if p['dst_port'] else p['dst_ip'],
                    })
        if truncated:
            break

    arr = np.array(lengths, dtype=np.float64) if lengths else np.array([0.0])
    return {
        'input_path': path,
        'files_count': len(files),
        'files': [os.path.basename(f) for f in files],
        'total_size_mb': total_size_mb,
        'packets_scanned': pkt_count,
        'truncated_at_max_packets': truncated,
        'time_start_epoch': round(float(first_ts), 3) if first_ts is not None else None,
        'time_end_epoch': round(float(last_ts), 3) if last_ts is not None else None,
        'duration_sec': round(float(last_ts - first_ts), 3) if (first_ts is not None and last_ts is not None) else 0.0,
        'protocols': dict(proto_counts.most_common(12)),
        'vlans': {str(k): int(v) for k, v in vlan_counts.most_common(10)},
        'packet_len_stats': {
            'min': int(arr.min()),
            'p50': round(float(np.percentile(arr, 50)), 2),
            'p95': round(float(np.percentile(arr, 95)), 2),
            'max': int(arr.max()),
            'mean': round(float(arr.mean()), 2),
        },
        'tcp_flags': dict(tcp_flag_counts),
        'top_src_ips': dict(src_ips.most_common(10)),
        'top_dst_ips': dict(dst_ips.most_common(10)),
        'top_dst_ports': dict(dst_ports.most_common(12)),
        'sample_packets': samples,
    }


def _finalize_flow(f, label_val: str):
    dur = max(0.0, f['end_ts'] - f['start_ts'])
    tot_pkts = f['fwd_pkts'] + f['bwd_pkts']
    tot_bytes = f['fwd_bytes'] + f['bwd_bytes']
    lens = np.array(f['lens'], dtype=np.float64)
    if len(f['iats']) > 0:
        iats_ms = np.array(f['iats'], dtype=np.float64) * 1000.0
        iat_min, iat_mean, iat_max, iat_std = float(iats_ms.min()), float(iats_ms.mean()), float(iats_ms.max()), float(iats_ms.std(ddof=0))
    else:
        iat_min = iat_mean = iat_max = iat_std = 0.0
    eps = max(dur, 1e-6)
    return {
        'flow_start_ts': round(float(f['start_ts']), 6),
        'flow_end_ts': round(float(f['end_ts']), 6),
        'duration_sec': round(float(dur), 6),
        'vlan_id': int(f['vlan']),
        'protocol': f['proto'],
        'src_ip': f['src_ip'],
        'src_port': int(f['src_port']),
        'dst_ip': f['dst_ip'],
        'dst_port': int(f['dst_port']),
        'fwd_pkts': int(f['fwd_pkts']),
        'bwd_pkts': int(f['bwd_pkts']),
        'total_pkts': int(tot_pkts),
        'fwd_bytes': int(f['fwd_bytes']),
        'bwd_bytes': int(f['bwd_bytes']),
        'total_bytes': int(tot_bytes),
        'bytes_per_sec': round(float(tot_bytes / eps), 3),
        'pkts_per_sec': round(float(tot_pkts / eps), 3),
        'pkt_len_min': int(lens.min()),
        'pkt_len_mean': round(float(lens.mean()), 3),
        'pkt_len_max': int(lens.max()),
        'pkt_len_std': round(float(lens.std(ddof=0)), 3),
        'iat_min_ms': round(iat_min, 3),
        'iat_mean_ms': round(iat_mean, 3),
        'iat_max_ms': round(iat_max, 3),
        'iat_std_ms': round(iat_std, 3),
        'tcp_syn_cnt': int(f['syn']),
        'tcp_ack_cnt': int(f['ack']),
        'tcp_fin_cnt': int(f['fin']),
        'tcp_rst_cnt': int(f['rst']),
        'tcp_psh_cnt': int(f['psh']),
        'tcp_urg_cnt': int(f['urg']),
        'label': label_val,
    }


def pcap_to_flows(input_path: str, output_path: str, idle_timeout_sec: float = 60.0, default_label: str = 'benign'):
    files = _iter_pcap_files(input_path)
    active = {}
    finished = []
    pkt_total = 0
    skipped_non_ip = 0

    for fpath in files:
        with open(fpath, 'rb') as fp:
            reader = _open_pcap_reader(fp)
            for ts, buf in reader:
                pkt_total += 1
                try:
                    p = _parse_packet(buf)
                except Exception:
                    skipped_non_ip += 1
                    continue
                if p['l3'] != 'IP':
                    skipped_non_ip += 1
                    continue

                ep_src = (p['src_ip'], p['src_port'])
                ep_dst = (p['dst_ip'], p['dst_port'])
                if ep_src <= ep_dst:
                    key = (p['vlan'], p['proto'], ep_src, ep_dst)
                else:
                    key = (p['vlan'], p['proto'], ep_dst, ep_src)

                plen = len(buf)
                cur = active.get(key)
                if cur is not None and (ts - cur['end_ts']) > idle_timeout_sec:
                    finished.append(_finalize_flow(cur, default_label))
                    cur = None

                if cur is None:
                    cur = {
                        'start_ts': float(ts), 'end_ts': float(ts), 'vlan': p['vlan'], 'proto': p['proto'],
                        'src_ip': p['src_ip'], 'src_port': p['src_port'], 'dst_ip': p['dst_ip'], 'dst_port': p['dst_port'],
                        'fwd_pkts': 0, 'bwd_pkts': 0, 'fwd_bytes': 0, 'bwd_bytes': 0,
                        'lens': [], 'iats': [],
                        'syn': 0, 'ack': 0, 'fin': 0, 'rst': 0, 'psh': 0, 'urg': 0,
                    }
                    active[key] = cur
                else:
                    iat = max(0.0, float(ts) - cur['end_ts'])
                    cur['iats'].append(iat)
                    cur['end_ts'] = max(cur['end_ts'], float(ts))

                is_fwd = (p['src_ip'] == cur['src_ip'] and p['src_port'] == cur['src_port'])
                if is_fwd:
                    cur['fwd_pkts'] += 1
                    cur['fwd_bytes'] += plen
                else:
                    cur['bwd_pkts'] += 1
                    cur['bwd_bytes'] += plen
                cur['lens'].append(plen)

                if p['proto'] == 'TCP':
                    fl = p['tcp_flags']
                    if fl & 0x02: cur['syn'] += 1
                    if fl & 0x10: cur['ack'] += 1
                    if fl & 0x01: cur['fin'] += 1
                    if fl & 0x04: cur['rst'] += 1
                    if fl & 0x08: cur['psh'] += 1
                    if fl & 0x20: cur['urg'] += 1

    for cur in active.values():
        finished.append(_finalize_flow(cur, default_label))

    finished.sort(key=lambda r: r['flow_start_ts'])
    df = pd.DataFrame(finished)

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    ext = os.path.splitext(output_path)[1].lower()
    if ext in ('.parquet', '.pq'):
        df.to_parquet(output_path, index=False)
    elif ext == '.csv':
        df.to_csv(output_path, index=False)
    elif ext == '.jsonl':
        df.to_json(output_path, orient='records', lines=True)
    else:
        raise ValueError(f'Unsupported output format "{ext}". Use .parquet, .csv, or .jsonl')

    return {
        'ok': True,
        'input_path': input_path,
        'files_processed': len(files),
        'packets_total': pkt_total,
        'packets_non_ip_skipped': skipped_non_ip,
        'flows_extracted': int(len(df)),
        'columns_count': int(len(df.columns)),
        'protocols': df['protocol'].value_counts().to_dict() if len(df) else {},
        'output_path': output_path,
        'output_size_mb': round(os.path.getsize(output_path) / (1024 * 1024), 3),
    }


def load_df(path: str) -> pd.DataFrame:
    ext = os.path.splitext(path)[1].lower()
    if ext == '.csv':
        return pd.read_csv(path, low_memory=False)
    if ext in ('.parquet', '.pq'):
        return pd.read_parquet(path)
    if ext == '.jsonl':
        return pd.read_json(path, lines=True)
    if ext == '.json':
        return pd.read_json(path)
    raise ValueError(f'Unsupported file extension: {ext}. Supported: .csv, .parquet, .jsonl, .json, .pcap, .pcapng')


def inspect_dataset(path: str, sample_rows: int = 5):
    ext = os.path.splitext(path)[1].lower()
    if ext in ('.pcap', '.pcapng') or (os.path.isdir(path) and (glob.glob(os.path.join(path, '*.pcap')) or glob.glob(os.path.join(path, '*.pcapng')))):
        return inspect_pcap(path)
    if not os.path.isfile(path):
        raise FileNotFoundError(f'File not found: {path}')
    df = load_df(path)
    cols = []
    for col in df.columns:
        s = df[col]
        info = {
            'name': str(col),
            'dtype': str(s.dtype),
            'null_count': int(s.isna().sum()),
            'nunique': int(s.nunique(dropna=True)),
        }
        if pd.api.types.is_numeric_dtype(s) and not pd.api.types.is_bool_dtype(s):
            clean = s.replace([np.inf, -np.inf], np.nan).dropna()
            if len(clean) > 0:
                info['min'] = float(clean.min())
                info['p50'] = float(clean.quantile(0.50))
                info['p95'] = float(clean.quantile(0.95))
                info['max'] = float(clean.max())
                info['mean'] = float(clean.mean())
                info['std'] = float(clean.std(ddof=0))
                info['inf_count'] = int(np.isinf(s.dropna()).sum())
        else:
            top = s.dropna().astype(str).value_counts().head(5).to_dict()
            info['top_values'] = {str(k): int(v) for k, v in top.items()}
        cols.append(info)

    sample = json.loads(df.head(max(1, min(20, sample_rows))).to_json(orient='records', date_format='iso'))
    return {
        'file': path,
        'file_size_mb': round(os.path.getsize(path) / (1024 * 1024), 3),
        'rows': int(len(df)),
        'columns_count': int(len(df.columns)),
        'duplicate_rows': int(df.duplicated().sum()),
        'columns': cols,
        'sample_rows': sample,
    }


def validate_dataset(path: str, label_col: str = 'label', mitre_col: str = 'mitre_technique_id', ref_path: str = ''):
    if not os.path.isfile(path):
        raise FileNotFoundError(f'File not found: {path}')
    df = load_df(path)

    with open(MITRE_INDEX_PATH, 'r', encoding='utf-8') as f:
        mitre = json.load(f)
    valid_techs = {t['id']: t for t in mitre['techniques']}
    valid_tactics = {t['id']: t for t in mitre['tactics']}

    report = {
        'file': path,
        'rows': int(len(df)),
        'columns_count': int(len(df.columns)),
        'duplicate_rows': int(df.duplicated().sum()),
        'null_cells_total': int(df.isna().sum().sum()),
        'inf_cells_total': 0,
        'errors': [],
        'warnings': [],
    }

    if report['null_cells_total'] > 0:
        null_cols = {str(c): int(v) for c, v in df.isna().sum().items() if v > 0}
        report['null_columns'] = null_cols
        report['errors'].append(
            f'Found {report["null_cells_total"]} null cells across columns {null_cols}. Fill benign metadata with "NONE"/"benign"/False (0 NaNs).'
        )

    for col in df.columns:
        s = df[col]
        if pd.api.types.is_numeric_dtype(s) and not pd.api.types.is_bool_dtype(s):
            inf_c = int(np.isinf(s.dropna()).sum())
            report['inf_cells_total'] += inf_c
            if inf_c > 0:
                report['warnings'].append(f'Column "{col}" has {inf_c} Inf/-Inf values')

    if label_col in df.columns:
        vc = df[label_col].fillna('<NULL>').astype(str).value_counts()
        report['label_distribution'] = {str(k): int(v) for k, v in vc.items()}
    else:
        report['errors'].append(f'Label column "{label_col}" not found in dataset.')

    if mitre_col in df.columns:
        raw_ids = df[mitre_col].dropna().astype(str).str.strip()
        non_empty = raw_ids[~raw_ids.isin(['', 'none', 'None', 'NONE', 'benign', 'BENIGN', 'N/A', '-'])]
        counts = non_empty.value_counts().to_dict()
        invalid = []
        valid_found = {}
        for mid, cnt in counts.items():
            if mid in valid_techs:
                valid_found[mid] = {'name': valid_techs[mid]['name'], 'count': int(cnt)}
            else:
                invalid.append({'id': mid, 'count': int(cnt)})
        report['mitre_techniques_valid'] = valid_found
        report['mitre_techniques_invalid'] = invalid
        if invalid:
            report['errors'].append(f'Found {len(invalid)} invalid MITRE ATT&CK technique IDs (not in v{mitre["version"]}).')
    else:
        report['warnings'].append(f'MITRE column "{mitre_col}" not found.')

    if 'mitre_tactic_id' in df.columns:
        t_ids = df['mitre_tactic_id'].dropna().astype(str).str.strip()
        t_non_empty = t_ids[~t_ids.isin(['', 'none', 'None', 'NONE', 'benign', 'BENIGN', 'N/A', '-'])]
        bad_t = [tid for tid in t_non_empty.unique() if tid not in valid_tactics]
        if bad_t:
            report['errors'].append(f'Invalid MITRE tactic IDs: {bad_t}')

    if ref_path:
        if not os.path.isfile(ref_path):
            report['warnings'].append(f'Reference benign file not found: {ref_path}')
        else:
            ref_df = load_df(ref_path)
            ref_cols = set(ref_df.columns)
            cur_cols = set(df.columns)
            missing = sorted(ref_cols - cur_cols)
            extra = sorted(cur_cols - ref_cols)
            report['schema_diff_vs_benign'] = {
                'missing_from_generated': missing,
                'added_columns': extra,
            }
            if missing:
                report['errors'].append(f'Missing benign feature columns: {missing}')
            elif label_col in df.columns:
                ben_mask = df[label_col].astype(str).str.strip().str.lower().isin(['benign', '0', 'normal', 'false'])
                ben_df = df[ben_mask]
                if len(ben_df) != len(ref_df):
                    report['errors'].append(
                        f'Benign row count mismatch vs reference: generated has {len(ben_df)}, reference has {len(ref_df)}.'
                    )
                else:
                    cmp_cols = [c for c in ref_df.columns if c != label_col]
                    sort_keys = [c for c in ['flow_start_ts', 'src_ip', 'dst_ip', 'src_port', 'dst_port'] if c in cmp_cols]
                    b_s = ben_df[cmp_cols].sort_values(sort_keys).reset_index(drop=True) if sort_keys else ben_df[cmp_cols].reset_index(drop=True)
                    r_s = ref_df[cmp_cols].sort_values(sort_keys).reset_index(drop=True) if sort_keys else ref_df[cmp_cols].reset_index(drop=True)
                    mod_cols = []
                    for c in cmp_cols:
                        if pd.api.types.is_numeric_dtype(r_s[c]) and not pd.api.types.is_bool_dtype(r_s[c]):
                            if not np.allclose(b_s[c].to_numpy(dtype=float), r_s[c].to_numpy(dtype=float), rtol=1e-4, atol=1e-4, equal_nan=True):
                                mod_cols.append(c)
                        else:
                            if not (b_s[c].astype(str).to_numpy() == r_s[c].astype(str).to_numpy()).all():
                                mod_cols.append(c)
                    report['benign_rows_preserved'] = (len(mod_cols) == 0)
                    if mod_cols:
                        report['errors'].append(
                            f'Benign baseline rows were modified in columns {mod_cols[:8]}; never alter original benign features.'
                        )

    report['status'] = 'PASS' if not report['errors'] else 'FAIL'
    return report


def _is_rfc1918(ip: str) -> bool:
    s = str(ip).strip()
    if s.startswith('10.') or s.startswith('192.168.'):
        return True
    if s.startswith('172.'):
        parts = s.split('.')
        if len(parts) == 4:
            try:
                return 16 <= int(parts[1]) <= 31
            except ValueError:
                return False
    return False


def _load_attack_tree_nodes(tree_path: str):
    with open(tree_path, 'r', encoding='utf-8') as f:
        tree = json.load(f)
    all_nodes = {}
    leaf_nodes = {}

    def walk(obj):
        if isinstance(obj, dict):
            if 'node_id' in obj:
                nid = str(obj['node_id'])
                all_nodes[nid] = obj
                tid_raw = str(obj.get('mitre_technique_id') or '').strip()
                if tid_raw and tid_raw.upper() not in ('NONE', 'N/A', '-', 'NULL', 'BENIGN') and nid.upper() not in ('ROOT', 'N0'):
                    leaf_nodes[nid] = obj
            for v in obj.values():
                walk(v)
        elif isinstance(obj, list):
            for v in obj:
                walk(v)

    walk(tree)
    return tree, all_nodes, leaf_nodes


def audit_leakage(path: str, label_col: str = 'label', auc_threshold: float = 0.97, attack_tree_path: str = ''):
    if not os.path.isfile(path):
        raise FileNotFoundError(f'File not found: {path}')
    df = load_df(path)
    if label_col not in df.columns:
        raise ValueError(f'Label column "{label_col}" not found.')

    y_raw = df[label_col].astype(str).str.strip().str.lower()
    y = (~y_raw.isin(['benign', '0', 'normal', 'false'])).astype(int)

    meta_skip = {
        label_col, 'mitre_tactic_id', 'mitre_tactic_name',
        'mitre_technique_id', 'mitre_technique_name',
        'attack_category', 'campaign_id', 'difficulty_tier',
        'attack_tree_node_id', 'attack_tree_branch',
        'is_synthetic', 'split'
    }

    report = {
        'file': path,
        'rows': int(len(df)),
        'benign_rows': int((y == 0).sum()),
        'attack_rows': int((y == 1).sum()),
        'shortcut_leakage_flags': [],
        'categorical_leakage_flags': [],
        'invariant_violations': [],
        'domain_violations': [],
        'per_technique_summary': {},
        'attack_tree_audit': None,
        'constant_attack_features': [],
        'split_overlap_rows': 0,
        'split_prevalence': {},
        'behavioral_rf_audit': None,
    }

    has_both = (y.nunique() == 2)
    nonneg_keywords = ('dur', 'pkt', 'packet', 'byte', 'len', 'size', 'count', 'rate', 'iat', 'port')

    for col in df.columns:
        if col in meta_skip:
            continue
        s = df[col]
        if pd.api.types.is_numeric_dtype(s) and not pd.api.types.is_bool_dtype(s):
            clean = s.replace([np.inf, -np.inf], np.nan)
            cname_l = col.lower()
            if any(k in cname_l for k in nonneg_keywords):
                neg_c = int((clean < 0).sum())
                if neg_c > 0:
                    report['invariant_violations'].append(
                        f'Column "{col}" has {neg_c} negative values (likely invalid for flow/telemetry metric).'
                    )

            if has_both:
                valid_mask = clean.notna()
                if valid_mask.sum() >= 10 and y[valid_mask].nunique() == 2:
                    vals = clean[valid_mask].to_numpy()
                    if np.std(vals) > 0:
                        auc = float(roc_auc_score(y[valid_mask], vals))
                        eff_auc = max(auc, 1.0 - auc)
                        if eff_auc >= auc_threshold:
                            report['shortcut_leakage_flags'].append({
                                'column': col,
                                'single_feature_roc_auc': round(eff_auc, 4),
                                'note': 'Single feature alone nearly separates benign vs attack — inspect for synthetic artifact or metadata leakage.'
                            })

                atk_vals = clean[y == 1].dropna()
                if len(atk_vals) >= 10 and atk_vals.nunique() == 1:
                    report['constant_attack_features'].append({
                        'column': col,
                        'constant_value': float(atk_vals.iloc[0])
                    })

    # Categorical / metadata leakage checks (IPs, ports, VLANs, protocols)
    if has_both:
        b_df = df[y == 0]
        a_df = df[y == 1]
        cat_cols = [c for c in ['src_ip', 'dst_ip', 'dst_port', 'vlan_id', 'protocol'] if c in df.columns]
        for col in cat_cols:
            b_vals = b_df[col].dropna().astype(str)
            a_vals = a_df[col].dropna().astype(str)
            if len(a_vals) < 10:
                continue
            b_set = set(b_vals)
            only_atk = set(a_vals) - b_set
            only_atk_rows = int(a_vals.isin(only_atk).sum())
            only_atk_frac = only_atk_rows / len(a_vals)
            if only_atk_frac >= 0.03 and col in ('src_ip', 'dst_ip', 'dst_port', 'vlan_id', 'protocol'):
                report['categorical_leakage_flags'].append({
                    'column': col,
                    'kind': 'attack_only_values',
                    'attack_only_fraction': round(only_atk_frac, 4),
                    'sample_values': sorted(only_atk)[:5],
                    'note': f'{only_atk_rows}/{len(a_vals)} attack rows use {col} values never seen in benign.'
                })
            top_share = float(a_vals.value_counts(normalize=True).iloc[0])
            if col in ('src_ip', 'dst_ip') and top_share >= 0.80 and b_vals.nunique() >= 5:
                top_val = str(a_vals.value_counts().index[0])
                report['categorical_leakage_flags'].append({
                    'column': col,
                    'kind': 'single_host_dominance',
                    'dominant_value': top_val,
                    'attack_share': round(top_share, 4),
                    'note': f'{round(top_share*100,1)}% of attack rows share one {col} ({top_val}) while benign has {b_vals.nunique()} unique hosts.'
                })

        # Self-traffic check (src_ip == dst_ip never seen on benign SPAN mirrors)
        if 'src_ip' in df.columns and 'dst_ip' in df.columns:
            ben_self = int((b_df['src_ip'].astype(str) == b_df['dst_ip'].astype(str)).sum())
            atk_self = int((a_df['src_ip'].astype(str) == a_df['dst_ip'].astype(str)).sum())
            if atk_self > 0 and ben_self == 0:
                report['invariant_violations'].append(
                    f'Self-traffic violation: {atk_self} attack rows have src_ip == dst_ip (never observed in benign).'
                )

        # VLAN-to-host consistency check (known benign src_ip placed on wrong vlan_id)
        if 'src_ip' in df.columns and 'vlan_id' in df.columns:
            ben_ip_vlans = b_df.groupby(b_df['src_ip'].astype(str))['vlan_id'].apply(lambda s: set(s.astype(str))).to_dict()
            vlan_bad = 0
            for sip, vid in zip(a_df['src_ip'].astype(str), a_df['vlan_id'].astype(str)):
                if sip in ben_ip_vlans and vid not in ben_ip_vlans[sip]:
                    vlan_bad += 1
            if vlan_bad > 0:
                report['invariant_violations'].append(
                    f'VLAN topology violation: {vlan_bad} attack rows place a benign src_ip on a vlan_id it never uses in benign.'
                )

        # Service-pair (dst_ip, dst_port) topology fidelity for non-discovery attacks
        if 'dst_ip' in df.columns and 'dst_port' in df.columns:
            b_pairs = set(zip(b_df['dst_ip'].astype(str), b_df['dst_port'].astype(str)))
            non_disc = a_df
            if 'mitre_technique_id' in a_df.columns:
                non_disc = non_disc[~non_disc['mitre_technique_id'].astype(str).str.startswith('T1046')]
            if 'mitre_tactic_name' in non_disc.columns:
                non_disc = non_disc[non_disc['mitre_tactic_name'].astype(str).str.lower() != 'discovery']
            if len(non_disc) >= 10:
                nd_pairs = list(zip(non_disc['dst_ip'].astype(str), non_disc['dst_port'].astype(str)))
                unseen_pairs = [p for p in nd_pairs if p not in b_pairs]
                unseen_frac = len(unseen_pairs) / len(nd_pairs)
                if unseen_frac >= 0.20:
                    sample_p = sorted({f'{ip}:{pt}' for ip, pt in unseen_pairs})[:6]
                    report['categorical_leakage_flags'].append({
                        'column': '(dst_ip, dst_port)',
                        'kind': 'unseen_service_pairs',
                        'attack_only_fraction': round(unseen_frac, 4),
                        'unseen_rows': int(len(unseen_pairs)),
                        'total_non_discovery_attack_rows': int(len(nd_pairs)),
                        'sample_pairs': sample_p,
                        'note': f'{len(unseen_pairs)}/{len(nd_pairs)} non-discovery attack rows target (dst_ip, dst_port) pairs never observed in benign (e.g., auth/web ports on wrong hosts or external C2 using an internal-only port).'
                    })

        # IAT telescoping-sum & upper-bound physics check:
        #   1) iat_mean_ms == duration_sec*1000 / (total_pkts - 1)
        #   2) iat_max_ms <= duration_sec*1000 (a gap cannot exceed total flow duration)
        if {'duration_sec', 'total_pkts', 'iat_mean_ms'}.issubset(df.columns):
            m_atk = a_df[a_df['total_pkts'] >= 2]
            if len(m_atk) >= 5:
                dur_ms = m_atk['duration_sec'].astype(float) * 1000.0
                exp_iat = dur_ms / (m_atk['total_pkts'].astype(float) - 1.0)
                obs_iat = m_atk['iat_mean_ms'].astype(float)
                rel_err = (obs_iat - exp_iat).abs() / np.maximum(exp_iat, 0.005)
                bad_iat = int((rel_err > 0.15).sum())
                if bad_iat >= 3 and (bad_iat / len(m_atk)) >= 0.03:
                    report['invariant_violations'].append(
                        f'IAT physics violation: {bad_iat}/{len(m_atk)} multi-packet attack rows have iat_mean_ms differing >15% from duration_sec*1000/(total_pkts-1) (max rel err {round(float(rel_err.max()), 3)}).'
                    )
                if 'iat_max_ms' in df.columns:
                    bad_max = int((m_atk['iat_max_ms'].astype(float) > dur_ms + 0.01).sum())
                    if bad_max > 0:
                        report['invariant_violations'].append(
                            f'IAT bound violation: {bad_max} attack rows have iat_max_ms > duration_sec*1000 (physically impossible).'
                        )

    col_set = set(df.columns)
    for col in df.columns:
        if 'min' in col.lower():
            cand_max = col.replace('min', 'max').replace('Min', 'Max').replace('MIN', 'MAX')
            if cand_max in col_set and cand_max != col:
                if pd.api.types.is_numeric_dtype(df[col]) and pd.api.types.is_numeric_dtype(df[cand_max]):
                    bad = int((df[col] > df[cand_max]).sum())
                    if bad > 0:
                        report['invariant_violations'].append(f'Invariant violation: "{col}" > "{cand_max}" in {bad} rows.')

    if 'split' in df.columns:
        feat_cols = [c for c in df.columns if c not in meta_skip]
        if feat_cols:
            tr = df[df['split'].astype(str).str.lower() == 'train'][feat_cols]
            te = df[df['split'].astype(str).str.lower() == 'test'][feat_cols]
            if len(tr) > 0 and len(te) > 0:
                tr_h = set(pd.util.hash_pandas_object(tr, index=False))
                te_h = pd.util.hash_pandas_object(te, index=False)
                overlap = int(te_h.isin(tr_h).sum())
                report['split_overlap_rows'] = overlap
                if overlap > 0:
                    report['invariant_violations'].append(
                        f'Train/Test leakage: {overlap} test rows have identical feature hashes to train rows.'
                    )
        for sp_name, grp in df.groupby(df['split'].astype(str).str.lower()):
            sp_y = (~grp[label_col].astype(str).str.strip().str.lower().isin(['benign', '0', 'normal', 'false'])).astype(int)
            report['split_prevalence'][sp_name] = {
                'rows': int(len(grp)),
                'attack_rows': int(sp_y.sum()),
                'attack_rate': round(float(sp_y.mean()), 4),
            }
        tr_p = report['split_prevalence'].get('train', {}).get('attack_rate', 0)
        te_p = report['split_prevalence'].get('test', {}).get('attack_rate', 0)
        if tr_p > 0 and te_p > tr_p * 1.35 and (te_p - tr_p) > 0.02:
            report['categorical_leakage_flags'].append({
                'column': 'split',
                'kind': 'inverted_split_prevalence',
                'train_attack_rate': tr_p,
                'test_attack_rate': te_p,
                'note': 'Test split has higher attack prevalence than train; enforce train >= val >= test (e.g., train ~11-14%, val ~9-11%, test ~7-10%).'
            })
        if report['benign_rows'] >= 2000 and 0 < tr_p < 0.06:
            report['domain_violations'].append(
                f'Low attack prevalence in train split ({tr_p:.4f} < 0.06 on {report["benign_rows"]} benign rows); scale deterministic per-node split_counts to target ~10-13% train / 9-11% val / 7.5-9.5% test prevalence.'
            )
        # Split temporal containment: attacks in split S must lie inside S's benign [min_ts, max_ts]
        if has_both and 'flow_start_ts' in df.columns:
            sp_lower = df['split'].astype(str).str.lower()
            for sp_name in sorted(sp_lower.unique()):
                sb = df[(sp_lower == sp_name) & (y == 0)]['flow_start_ts'].dropna()
                sa = df[(sp_lower == sp_name) & (y == 1)]['flow_start_ts'].dropna()
                if len(sb) > 0 and len(sa) > 0:
                    b_min, b_max = float(sb.min()), float(sb.max())
                    oob = int(((sa < b_min - 1.0) | (sa > b_max + 1.0)).sum())
                    if oob > 0:
                        report['invariant_violations'].append(
                            f'Split temporal leakage in "{sp_name}": {oob}/{len(sa)} attack rows fall outside that split\'s benign window [{b_min:.1f}, {b_max:.1f}].'
                        )

    # ------------------------------------------------------------------
    # Domain, Attack-Tree, Wire-Speed & Per-Technique Semantics Audit
    # ------------------------------------------------------------------
    if has_both:
        b_df = df[y == 0]
        a_df = df[y == 1]

        # 1) Physical NIC wire-speed sanity for multi-packet synthetic flows
        if {'total_pkts', 'duration_sec', 'pkts_per_sec', 'bytes_per_sec'}.issubset(df.columns):
            mp = a_df[a_df['total_pkts'] >= 5]
            if len(mp) > 0:
                bad_pps = int((mp['pkts_per_sec'].astype(float) > 200000.0).sum())
                bad_bps = int((mp['bytes_per_sec'].astype(float) > 1.25e9).sum())
                bad_burst = int(((mp['total_pkts'] >= 100) & (mp['duration_sec'].astype(float) < 0.005)).sum())
                if bad_pps > 0 or bad_bps > 0 or bad_burst > 0:
                    report['domain_violations'].append(
                        f'Impossible NIC wire-speed on multi-packet attacks: {bad_pps} rows >200k pps, {bad_bps} rows >10 Gbps (1.25e9 B/s), {bad_burst} rows pack >=100 pkts into <5ms. Scale flood duration realistically (e.g., 0.1-15s).'
                    )

        # 1b) ICMP port sanity (ICMP has no L4 ports: src_port == 0 and dst_port == 0)
        if {'protocol', 'src_port', 'dst_port'}.issubset(df.columns):
            icmp_atk = a_df[a_df['protocol'].astype(str).str.upper() == 'ICMP']
            if len(icmp_atk) > 0:
                bad_icmp = int(((icmp_atk['src_port'].astype(int) != 0) | (icmp_atk['dst_port'].astype(int) != 0)).sum())
                if bad_icmp > 0:
                    report['invariant_violations'].append(
                        f'ICMP port violation: {bad_icmp}/{len(icmp_atk)} ICMP attack rows have non-zero src_port/dst_port; set src_port=0 and dst_port=0 for ICMP.'
                    )

        # 2) Internal RFC1918 foothold check + disjoint split footholds
        if 'src_ip' in df.columns:
            ben_internal_srcs = {ip for ip in b_df['src_ip'].dropna().astype(str).unique() if _is_rfc1918(ip)}
            if len(ben_internal_srcs) >= 5:
                internal_origin_prefixes = ('T1046', 'T1110', 'T1021', 'T1090', 'T1071', 'T1041', 'T1048', 'T1039')
                if 'mitre_technique_id' in a_df.columns:
                    int_atk = a_df[a_df['mitre_technique_id'].astype(str).str.startswith(internal_origin_prefixes)]
                else:
                    int_atk = a_df
                ext_fhs = sorted({ip for ip in int_atk['src_ip'].dropna().astype(str).unique() if not _is_rfc1918(ip)})
                if ext_fhs:
                    report['domain_violations'].append(
                        f'External IP used as internal compromised foothold: {ext_fhs[:5]}. Use only internal RFC1918 benign src_ip hosts as footholds.'
                    )
                if 'split' in df.columns and len(ben_internal_srcs) >= 9:
                    sp_l = a_df['split'].astype(str).str.lower()
                    sp_sets = {
                        sp_n: set(a_df.loc[sp_l == sp_n, 'src_ip'].dropna().astype(str).unique())
                        for sp_n in ('train', 'val', 'test') if (sp_l == sp_n).any()
                    }
                    overlaps = []
                    sp_names = sorted(sp_sets.keys())
                    for i in range(len(sp_names)):
                        for j in range(i + 1, len(sp_names)):
                            ov = sp_sets[sp_names[i]] & sp_sets[sp_names[j]]
                            if ov:
                                overlaps.append(f'{sp_names[i]}&{sp_names[j]}={sorted(ov)[:3]}')
                    if overlaps:
                        report['domain_violations'].append(
                            f'Foothold src_ip overlap across splits: {", ".join(overlaps)}. Assign disjoint internal footholds per split.'
                        )

        # 3) Attack Tree 1:1 coverage, metadata parity, hierarchy & kill-chain stage ordering
        resolved_tree = attack_tree_path.strip() if attack_tree_path else ''
        if not resolved_tree:
            cand_tree = os.path.join(os.path.dirname(os.path.abspath(path)), 'attack_tree.json')
            if os.path.isfile(cand_tree):
                resolved_tree = cand_tree
        if resolved_tree and os.path.isfile(resolved_tree):
            try:
                _, all_nodes, leaf_nodes = _load_attack_tree_nodes(resolved_tree)
                tree_rep = {
                    'file': resolved_tree,
                    'leaf_nodes_defined': len(leaf_nodes),
                    'leaf_nodes_present': 0,
                    'orphan_nodes': [],
                    'split_coverage_gaps': [],
                    'metadata_mismatches': [],
                    'non_root_parent_ratio': None,
                }
                if 'attack_tree_node_id' not in df.columns:
                    report['domain_violations'].append('attack_tree.json present but dataset lacks "attack_tree_node_id" column.')
                else:
                    used_ids = set(a_df['attack_tree_node_id'].dropna().astype(str).unique())
                    tree_rep['leaf_nodes_present'] = len(used_ids & set(leaf_nodes.keys()))
                    orphans = sorted(set(leaf_nodes.keys()) - used_ids)
                    unknowns = sorted(used_ids - set(leaf_nodes.keys()))
                    tree_rep['orphan_nodes'] = orphans
                    if orphans:
                        report['domain_violations'].append(
                            f'Attack Tree orphan nodes (0 rows generated): {orphans}. Ensure every leaf node targets a train-observed service pair and emits rows.'
                        )
                    if unknowns:
                        report['domain_violations'].append(
                            f'Dataset contains attack_tree_node_id not in attack_tree.json: {unknowns}.'
                        )
                    # Check split coverage per leaf node (if enough attack rows)
                    if 'split' in df.columns and len(a_df) >= 60:
                        req_splits = [s for s in ('train', 'val', 'test') if (a_df['split'].astype(str).str.lower() == s).any()]
                        for nid in sorted(leaf_nodes.keys()):
                            sub_n = a_df[a_df['attack_tree_node_id'].astype(str) == nid]
                            present_sp = set(sub_n['split'].astype(str).str.lower().unique())
                            miss_sp = [s for s in req_splits if s not in present_sp]
                            if miss_sp:
                                tree_rep['split_coverage_gaps'].append(f'{nid}:missing_{",".join(miss_sp)}')
                        if tree_rep['split_coverage_gaps']:
                            report['domain_violations'].append(
                                f'Attack Tree split coverage gaps (use per-node deterministic counts, not zero-prone multinomial): {tree_rep["split_coverage_gaps"][:6]}.'
                            )
                    # Check metadata parity (technique, tactic, protocol)
                    for nid, node in leaf_nodes.items():
                        sub_n = a_df[a_df['attack_tree_node_id'].astype(str) == nid]
                        if len(sub_n) == 0:
                            continue
                        for col_k, node_k in [('mitre_technique_id', 'mitre_technique_id'), ('mitre_tactic_id', 'mitre_tactic_id'), ('protocol', 'protocol')]:
                            if col_k in sub_n.columns and node.get(node_k):
                                obs = set(sub_n[col_k].astype(str).str.upper().unique())
                                raw_exp = node[node_k]
                                if col_k == 'protocol':
                                    if isinstance(raw_exp, list):
                                        exp_set = {str(x).strip().upper() for x in raw_exp if str(x).strip()}
                                    else:
                                        exp_set = {x.strip().upper() for x in str(raw_exp).replace('/', '+').replace(',', '+').split('+') if x.strip()}
                                    if not obs.issubset(exp_set):
                                        tree_rep['metadata_mismatches'].append(f'{nid}.{col_k}:obs={sorted(obs)} not in exp={sorted(exp_set)}')
                                else:
                                    exp = str(raw_exp).upper()
                                    if obs != {exp}:
                                        tree_rep['metadata_mismatches'].append(f'{nid}.{col_k}:obs={sorted(obs)}!=exp={exp}')
                    if tree_rep['metadata_mismatches']:
                        report['domain_violations'].append(
                            f'Attack Tree metadata mismatch: {tree_rep["metadata_mismatches"][:6]}.'
                        )
                    # Check hierarchical structure (not all post-stage-1 nodes flat under ROOT)
                    stages_present = sorted({int(n.get('stage_order', 0)) for n in leaf_nodes.values() if n.get('stage_order') is not None})
                    if len(leaf_nodes) >= 4 and len(stages_present) >= 3:
                        root_ids = {'ROOT', 'N0', 'root', 'n0', ''}
                        post_s1 = [n for n in leaf_nodes.values() if int(n.get('stage_order', 0)) > stages_present[0]]
                        if post_s1:
                            non_root = sum(1 for n in post_s1 if str(n.get('parent_id', '')) not in root_ids)
                            ratio = non_root / len(post_s1)
                            tree_rep['non_root_parent_ratio'] = round(ratio, 3)
                            if ratio < 0.5:
                                report['domain_violations'].append(
                                    f'Flat Attack Tree: only {non_root}/{len(post_s1)} post-stage-1 nodes link to causal parent nodes (most point directly to ROOT). Build a real hierarchical kill-chain DAG via parent_id.'
                                )
                    # Chronological stage ordering per train campaign
                    if {'split', 'campaign_id', 'flow_start_ts'}.issubset(df.columns) and len(stages_present) >= 2:
                        node_stage = {nid: int(n.get('stage_order', 0)) for nid, n in leaf_nodes.items() if n.get('stage_order') is not None}
                        tr_atk = a_df[a_df['split'].astype(str).str.lower() == 'train'].copy()
                        tr_atk['_stg'] = tr_atk['attack_tree_node_id'].astype(str).map(node_stage)
                        tr_atk = tr_atk[tr_atk['_stg'].notna()]
                        order_bad = 0
                        for _, cg in tr_atk.groupby('campaign_id'):
                            med_by_stg = cg.groupby('_stg')['flow_start_ts'].median().sort_index()
                            if len(med_by_stg) >= 2:
                                vals = med_by_stg.to_numpy()
                                if np.any(np.diff(vals) < -1.0):
                                    order_bad += 1
                        if order_bad > 0:
                            report['domain_violations'].append(
                                f'Kill-chain temporal inversion in {order_bad} train campaign(s): later Attack Tree stage_order has earlier median flow_start_ts.'
                            )
                report['attack_tree_audit'] = tree_rep
            except Exception as e:
                report['domain_violations'].append(f'Failed to parse attack_tree.json ({resolved_tree}): {e}')

        # 4) Per-technique NIDS behavioral & protocol semantics audit
        if 'mitre_technique_id' in a_df.columns:
            tech_groups = {str(tid).upper(): grp for tid, grp in a_df.groupby(a_df['mitre_technique_id'].astype(str).str.upper())}
            ben_train = b_df[b_df['split'].astype(str).str.lower() == 'train'] if 'split' in b_df.columns else b_df
            ben_proxy_ports = set()
            if 'dst_port' in ben_train.columns:
                pc = ben_train['dst_port'].value_counts()
                for pp in (3128, 8080, 8888, 1080):
                    if int(pc.get(pp, 0)) >= 3:
                        ben_proxy_ports.add(pp)

            for tid, g in sorted(tech_groups.items()):
                med_pkts = float(g['total_pkts'].median()) if 'total_pkts' in g.columns else 0.0
                med_dur = float(g['duration_sec'].median()) if 'duration_sec' in g.columns else 0.0
                med_fbytes = float(g['fwd_bytes'].median()) if 'fwd_bytes' in g.columns else 0.0
                med_pps = float(g['pkts_per_sec'].median()) if 'pkts_per_sec' in g.columns else 0.0
                protos = sorted(g['protocol'].astype(str).unique().tolist()) if 'protocol' in g.columns else []
                n_targets = int(g[['dst_ip', 'dst_port']].drop_duplicates().shape[0]) if {'dst_ip', 'dst_port'}.issubset(g.columns) else 0
                t_info = {
                    'rows': int(len(g)),
                    'protocols': protos,
                    'unique_targets': n_targets,
                    'med_pkts': round(med_pkts, 1),
                    'med_dur_sec': round(med_dur, 4),
                    'med_fwd_bytes': round(med_fbytes, 1),
                    'med_pps': round(med_pps, 1),
                }

                # T1046 Network Service Discovery: short probes across >=2 targets
                if tid == 'T1046':
                    if n_targets < 2:
                        report['domain_violations'].append('T1046 Discovery targets <2 distinct (dst_ip, dst_port) endpoints; port/service discovery should probe multiple services.')
                    if med_pkts > 16.0:
                        report['domain_violations'].append(f'T1046 Discovery median total_pkts={med_pkts:.1f} (>16) — port scans must be short probes (1-10 pkts), not bulk data sessions.')
                    if med_dur > 2.0:
                        report['domain_violations'].append(f'T1046 Discovery median duration_sec={med_dur:.3f}s (>2.0s) — port scan probes should be brief (<1s).')

                # T1021.002 SMB Lateral Movement: TCP:445 substantive session
                elif tid == 'T1021.002':
                    ports = {int(p) for p in g['dst_port'].dropna().unique()} if 'dst_port' in g.columns else set()
                    if ports != {445} or protos != ['TCP']:
                        report['domain_violations'].append(f'T1021.002 SMB must use TCP port 445 only (observed protos={protos}, ports={sorted(ports)}).')
                    if med_pkts < 8.0:
                        report['domain_violations'].append(f'T1021.002 SMB median total_pkts={med_pkts:.1f} (<8) — SMB admin share traversal requires multi-packet sessions.')
                    if 'T1046' in tech_groups and 'total_bytes' in g.columns:
                        if float(g['total_bytes'].median()) <= float(tech_groups['T1046']['total_bytes'].median()):
                            report['domain_violations'].append('T1021.002 SMB median total_bytes must exceed T1046 Discovery probe bytes.')

                # T1110.* Credential Access: must target real auth/app services (not DNS/NTP)
                elif tid.startswith('T1110'):
                    ports = {int(p) for p in g['dst_port'].dropna().unique()} if 'dst_port' in g.columns else set()
                    if ports and ports.issubset({53, 123, 5353, 0}):
                        report['domain_violations'].append(f'{tid} Credential Access targets non-auth ports {sorted(ports)}; target real auth/app services (e.g. 445, 389, 88, 443, 8443, 5432, 22, 3389).')

                # T1021.001 RDP / T1021.004 SSH / T1021.006 WinRM / T1087.002 LDAP / T1558.003 Kerberoasting
                elif tid == 'T1021.001':
                    ports = {int(p) for p in g['dst_port'].dropna().unique()} if 'dst_port' in g.columns else set()
                    if ports != {3389}:
                        report['domain_violations'].append(f'T1021.001 RDP must target port 3389 (observed {sorted(ports)}).')
                elif tid == 'T1021.004':
                    ports = {int(p) for p in g['dst_port'].dropna().unique()} if 'dst_port' in g.columns else set()
                    if ports != {22}:
                        report['domain_violations'].append(f'T1021.004 SSH must target port 22 (observed {sorted(ports)}).')
                elif tid == 'T1021.006':
                    ports = {int(p) for p in g['dst_port'].dropna().unique()} if 'dst_port' in g.columns else set()
                    if not ports or not ports.issubset({5985, 5986}):
                        report['domain_violations'].append(f'T1021.006 WinRM must target port 5985/5986 (observed {sorted(ports)}).')
                elif tid == 'T1087.002':
                    ports = {int(p) for p in g['dst_port'].dropna().unique()} if 'dst_port' in g.columns else set()
                    if not ports or not ports.issubset({389, 636, 3268, 3269}):
                        report['domain_violations'].append(f'T1087.002 Domain Account AD enumeration must target LDAP/GC ports 389/636/3268/3269 (observed {sorted(ports)}).')
                elif tid == 'T1558.003':
                    ports = {int(p) for p in g['dst_port'].dropna().unique()} if 'dst_port' in g.columns else set()
                    if ports != {88}:
                        report['domain_violations'].append(f'T1558.003 Kerberoasting must target Kerberos KDC port 88 (observed {sorted(ports)}).')

                # T1090 / T1090.001 Internal Proxy: use real proxy port when observed in benign
                elif tid.startswith('T1090'):
                    ports = {int(p) for p in g['dst_port'].dropna().unique()} if 'dst_port' in g.columns else set()
                    if ben_proxy_ports and not (ports & ben_proxy_ports):
                        report['domain_violations'].append(
                            f'{tid} Internal Proxy targets ports {sorted(ports)}, ignoring real benign proxy port(s) {sorted(ben_proxy_ports)}.'
                        )

                # T1071.001 Web C2 & T1071.004 DNS C2: protocol/port + periodic beaconing CV
                elif tid in ('T1071.001', 'T1071.004'):
                    ports = {int(p) for p in g['dst_port'].dropna().unique()} if 'dst_port' in g.columns else set()
                    if tid == 'T1071.001' and not ports.issubset({80, 443, 8080, 8443, 3128}):
                        report['domain_violations'].append(f'T1071.001 Web Protocols C2 targets non-web ports {sorted(ports)}.')
                    if tid == 'T1071.001' and 'dst_ip' in ben_train.columns and 'dst_port' in ben_train.columns:
                        ext_web = ben_train[(ben_train['dst_port'].isin([80, 443])) & (~ben_train['dst_ip'].astype(str).apply(_is_rfc1918))]
                        if len(ext_web) >= 5:
                            c2_ips = set(g['dst_ip'].dropna().astype(str).unique())
                            if c2_ips and all(_is_rfc1918(ip) for ip in c2_ips):
                                report['domain_violations'].append(
                                    f'T1071.001 Web Protocols C2 targets only internal RFC1918 host(s) {sorted(c2_ips)} even though benign train has external HTTPS/HTTP destinations; outbound Web C2 should target a benign-observed external web endpoint.'
                                )
                    if tid == 'T1071.004' and ports != {53}:
                        report['domain_violations'].append(f'T1071.004 DNS C2 must target port 53 (observed {sorted(ports)}).')
                    # Periodic beacon CV per (split, campaign_id)
                    if 'flow_start_ts' in g.columns:
                        grp_keys = [c for c in ('split', 'campaign_id') if c in g.columns]
                        cvs = []
                        if grp_keys:
                            for _, bg in g.groupby(grp_keys):
                                if len(bg) >= 4:
                                    ts_s = np.sort(bg['flow_start_ts'].to_numpy(dtype=float))
                                    diffs = np.diff(ts_s)
                                    m_d = float(np.mean(diffs))
                                    if m_d > 1e-6:
                                        cvs.append(float(np.std(diffs) / m_d))
                        if cvs:
                            med_cv = float(np.median(cvs))
                            t_info['beacon_interval_cv'] = round(med_cv, 3)
                            if med_cv > 0.35:
                                report['domain_violations'].append(
                                    f'{tid} C2 beacon inter-arrival CV={med_cv:.3f} (>0.35) — timestamps look uniform/random instead of periodic +-15% jitter beacons (target CV 0.05-0.25 per campaign).'
                                )
                    if tid == 'T1071.004' and 'difficulty_tier' in g.columns and 'total_bytes' in g.columns:
                        ben_dns = ben_train[ben_train['dst_port'] == 53] if 'dst_port' in ben_train.columns else pd.DataFrame()
                        noisy_dns = g[g['difficulty_tier'].astype(str).str.lower() == 'noisy']
                        if len(ben_dns) >= 5 and len(noisy_dns) >= 3:
                            if float(noisy_dns['total_bytes'].median()) <= float(ben_dns['total_bytes'].median()) * 1.25:
                                report['domain_violations'].append(
                                    f'T1071.004 noisy DNS C2 median total_bytes ({float(noisy_dns["total_bytes"].median()):.0f}B) barely exceeds benign DNS ({float(ben_dns["total_bytes"].median()):.0f}B); DNS C2 tunneling should elevate query/TXT payload size or packet count.'
                                )

                # T1041 Exfiltration Over C2 Channel: same endpoint as C2 + higher outbound volume
                elif tid == 'T1041':
                    c2_src = tech_groups.get('T1071.001')
                    if c2_src is None:
                        c2_src = tech_groups.get('T1071.004')
                    if c2_src is not None and {'dst_ip', 'dst_port'}.issubset(g.columns):
                        c2_ep = set(zip(c2_src['dst_ip'].astype(str), c2_src['dst_port'].astype(int)))
                        exf_ep = set(zip(g['dst_ip'].astype(str), g['dst_port'].astype(int)))
                        if not exf_ep.issubset(c2_ep):
                            report['domain_violations'].append(
                                f'T1041 Exfiltration Over C2 endpoints {sorted(exf_ep)} do not match established C2 endpoints {sorted(c2_ep)}.'
                            )
                        c2_med_fb = float(c2_src['fwd_bytes'].median())
                        if med_fbytes < c2_med_fb * 1.5:
                            report['domain_violations'].append(
                                f'T1041 Exfiltration median fwd_bytes ({med_fbytes:.0f}B) must be >=1.5x C2 beacon median fwd_bytes ({c2_med_fb:.0f}B).'
                            )

                # T1048.* Exfiltration Over Alternative Protocol: distinct from T1041 + outbound bulk
                elif tid.startswith('T1048'):
                    if 'T1041' in tech_groups and {'dst_ip', 'dst_port'}.issubset(g.columns):
                        ep_1041 = set(zip(tech_groups['T1041']['dst_ip'].astype(str), tech_groups['T1041']['dst_port'].astype(int)))
                        ep_1048 = set(zip(g['dst_ip'].astype(str), g['dst_port'].astype(int)))
                        if ep_1048 & ep_1041:
                            report['domain_violations'].append(
                                f'{tid} Exfil Over Alternative Protocol shares endpoint {sorted(ep_1048 & ep_1041)} with T1041 C2 Exfiltration.'
                            )

                # T1498.* Direct Network Flood: sustained high-volume within physical NIC rate
                elif tid.startswith('T1498'):
                    if 'difficulty_tier' in g.columns:
                        nf = g[g['difficulty_tier'].astype(str).str.lower() == 'noisy']
                    else:
                        nf = g
                    if len(nf) >= 3:
                        nf_pkts = float(nf['total_pkts'].median())
                        nf_dur = float(nf['duration_sec'].median())
                        nf_pps = float(nf['pkts_per_sec'].median())
                        t_info['noisy_med_pkts'] = round(nf_pkts, 1)
                        t_info['noisy_med_dur_sec'] = round(nf_dur, 4)
                        t_info['noisy_med_pps'] = round(nf_pps, 1)
                        if nf_pkts < 100.0:
                            report['domain_violations'].append(f'{tid} noisy flood median total_pkts={nf_pkts:.1f} (<100); Direct Network Flood requires high packet volume.')
                        if nf_dur < 0.05:
                            report['domain_violations'].append(f'{tid} noisy flood median duration_sec={nf_dur:.4f}s (<0.05s); sustained floods should span >=0.05s.')
                        if nf_pps < 50.0:
                            report['domain_violations'].append(f'{tid} noisy flood median pkts_per_sec={nf_pps:.1f} (<50 pps); flood rate too low.')

                report['per_technique_summary'][tid] = t_info

    # Behavioral-only RandomForest shortcut audit (excludes IPs, ports, VLANs, timestamps)
    if has_both and len(df) >= 50:
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.metrics import f1_score
        from sklearn.model_selection import train_test_split
        id_like = {'flow_start_ts', 'flow_end_ts', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 'vlan_id', 'protocol', 'timestamp'}
        beh_cols = [
            c for c in df.columns
            if c not in meta_skip and c not in id_like
            and pd.api.types.is_numeric_dtype(df[c]) and not pd.api.types.is_bool_dtype(df[c])
        ]
        if len(beh_cols) >= 3:
            X = df[beh_cols].replace([np.inf, -np.inf], np.nan).fillna(0.0)
            if 'split' in df.columns and set(df['split'].astype(str).str.lower()) >= {'train', 'test'}:
                tr_m = df['split'].astype(str).str.lower() == 'train'
                te_m = df['split'].astype(str).str.lower() == 'test'
                X_tr, y_tr, X_te, y_te = X[tr_m], y[tr_m], X[te_m], y[te_m]
            else:
                tr_idx, te_idx = train_test_split(df.index, test_size=0.3, stratify=y, random_state=42)
                tr_m = df.index.isin(tr_idx)
                te_m = df.index.isin(te_idx)
                X_tr, y_tr, X_te, y_te = X[tr_m], y[tr_m], X[te_m], y[te_m]
            if y_tr.nunique() == 2 and y_te.nunique() == 2:
                clf = RandomForestClassifier(n_estimators=60, max_depth=8, random_state=42)
                clf.fit(X_tr, y_tr)
                probs_te = clf.predict_proba(X_te)[:, 1]
                rf_auc = float(roc_auc_score(y_te, probs_te))
                top_imp = sorted(zip(clf.feature_importances_, beh_cols), reverse=True)[:5]
                rf_info = {
                    'test_roc_auc': round(rf_auc, 4),
                    'top_features': [{ 'feature': c, 'importance': round(float(v), 4) } for v, c in top_imp],
                    'suspiciously_perfect': rf_auc >= 0.995,
                    'under_separable': rf_auc < 0.65,
                }
                if 'difficulty_tier' in df.columns:
                    te_tiers = df.loc[te_m, 'difficulty_tier'].astype(str).str.lower().to_numpy()
                    y_te_np = y_te.to_numpy()
                    for tname in ('noisy', 'stealth'):
                        m_t = (y_te_np == 0) | (te_tiers == tname)
                        if (y_te_np[m_t] == 1).sum() >= 3 and (y_te_np[m_t] == 0).sum() >= 5:
                            rf_info[f'{tname}_vs_benign_auc'] = round(float(roc_auc_score(y_te_np[m_t], probs_te[m_t])), 4)
                if 'mitre_technique_id' in df.columns:
                    mc_y = df['mitre_technique_id'].astype(str).where(y == 1, 'BENIGN')
                    if mc_y[tr_m].nunique() >= 3 and mc_y[te_m].nunique() >= 3:
                        mc_clf = RandomForestClassifier(n_estimators=80, max_depth=10, random_state=42)
                        mc_clf.fit(X_tr, mc_y[tr_m])
                        mc_pred = mc_clf.predict(X_te)
                        rf_info['multiclass_technique_macro_f1'] = round(float(f1_score(mc_y[te_m], mc_pred, average='macro', zero_division=0)), 4)
                report['behavioral_rf_audit'] = rf_info
                if rf_auc >= 0.995:
                    report['shortcut_leakage_flags'].append({
                        'column': 'behavioral_rf_composite',
                        'single_feature_roc_auc': round(rf_auc, 4),
                        'note': 'Behavioral-only RandomForest achieved >=0.995 Test ROC-AUC; stealth variants likely need closer overlap with benign feature distributions.'
                    })
                elif rf_auc < 0.65:
                    report['invariant_violations'].append(
                        f'Indistinguishable attacks (under_separable): Behavioral-only RandomForest Test ROC-AUC={rf_auc:.4f} (< 0.65). Do not copy benign rows verbatim; target realistic behavioral signal in 0.80-0.98.'
                    )
                st_auc = rf_info.get('stealth_vs_benign_auc', 0.0)
                ns_auc = rf_info.get('noisy_vs_benign_auc', 0.0)
                if st_auc >= 0.985:
                    report['shortcut_leakage_flags'].append({
                        'column': 'behavioral_rf_stealth',
                        'single_feature_roc_auc': st_auc,
                        'note': 'Stealth-only vs benign RF Test ROC-AUC >= 0.985; stealth flows must anchor closely (+-15-20%) to matched benign train donors across EVERY technique.'
                    })
                if st_auc >= 0.93 and ns_auc > 0 and (st_auc > ns_auc + 0.01):
                    report['domain_violations'].append(
                        f'Stealth/noisy tier inversion: stealth_vs_benign_auc ({st_auc:.4f}) exceeds noisy_vs_benign_auc ({ns_auc:.4f}); ensure EVERY technique branches explicitly on difficulty_tier with interleaved k % 2 == 0 assignment.'
                    )

    report['shortcut_leakage_flags'].sort(key=lambda x: x['single_feature_roc_auc'], reverse=True)
    report['status'] = (
        'PASS'
        if not report['shortcut_leakage_flags']
        and not report['categorical_leakage_flags']
        and not report['invariant_violations']
        and not report['domain_violations']
        else 'REVIEW_REQUIRED'
    )
    return report


def main():
    payload = json.loads(sys.stdin.read())
    action = payload.get('action')
    if action == 'inspect':
        res = inspect_dataset(payload['file_path'], int(payload.get('sample_rows', 5)))
    elif action == 'pcap_inspect':
        res = inspect_pcap(payload['file_path'], int(payload.get('max_packets', 200000)))
    elif action == 'pcap_to_flows':
        res = pcap_to_flows(
            payload['input_path'],
            payload['output_path'],
            float(payload.get('idle_timeout_sec', 60.0)),
            str(payload.get('default_label', 'benign')),
        )
    elif action == 'validate':
        res = validate_dataset(
            payload['file_path'],
            payload.get('label_col', 'label'),
            payload.get('mitre_col', 'mitre_technique_id'),
            payload.get('reference_benign_path', ''),
        )
    elif action == 'audit':
        res = audit_leakage(
            payload['file_path'],
            payload.get('label_col', 'label'),
            float(payload.get('auc_threshold', 0.97)),
            str(payload.get('attack_tree_path', '')),
        )
    else:
        raise ValueError(f'Unknown action: {action}')
    print(json.dumps(res, ensure_ascii=False))


if __name__ == '__main__':
    main()
