import json
import os
import sys
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

MITRE_INDEX_PATH = os.environ.get('MITRE_INDEX_PATH', r'C:\llama-cpp\data\mitre\attack-index.json')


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
    raise ValueError(f'Unsupported file extension: {ext}. Supported: .csv, .parquet, .jsonl, .json')


def inspect_dataset(path: str, sample_rows: int = 5):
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

    report['status'] = 'PASS' if not report['errors'] else 'FAIL'
    return report


def audit_leakage(path: str, label_col: str = 'label', auc_threshold: float = 0.97):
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
        'is_synthetic', 'split'
    }

    report = {
        'file': path,
        'rows': int(len(df)),
        'benign_rows': int((y == 0).sum()),
        'attack_rows': int((y == 1).sum()),
        'shortcut_leakage_flags': [],
        'invariant_violations': [],
        'constant_attack_features': [],
        'split_overlap_rows': 0,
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

    report['shortcut_leakage_flags'].sort(key=lambda x: x['single_feature_roc_auc'], reverse=True)
    report['status'] = (
        'PASS'
        if not report['shortcut_leakage_flags'] and not report['invariant_violations']
        else 'REVIEW_REQUIRED'
    )
    return report


def main():
    payload = json.loads(sys.stdin.read())
    action = payload.get('action')
    if action == 'inspect':
        res = inspect_dataset(payload['file_path'], int(payload.get('sample_rows', 5)))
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
        )
    else:
        raise ValueError(f'Unknown action: {action}')
    print(json.dumps(res, ensure_ascii=False))


if __name__ == '__main__':
    main()
