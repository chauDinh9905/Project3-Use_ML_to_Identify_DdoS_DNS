"""
Bước 4 - Huấn luyện và so sánh mô hình: DrDoS_DNS so với BENIGN.

Đầu vào : data/processed/dns_binary.parquet, reports/features.json   (Bước 3)
          data/parquet/DrDoS_DNS.parquet  (tuỳ chọn, --raw, cho thí nghiệm "thổi phồng điểm số")
Đầu ra  : reports/buoc4_ket_qua.csv          - mọi lần chạy: thí nghiệm, cách chia, mô hình, seed, chỉ số val/test
          reports/buoc4_tham_so.json         - tham số tốt nhất (chọn trên val) và ngưỡng
          reports/buoc4_du_doan_test.parquet - xác suất dự đoán trên test (dùng cho phân tích lỗi Bước 6)
          reports/buoc4_tam_quan_trong.csv   - permutation importance so với mutual information
          reports/figures/buoc4_*.png        - ma trận nhầm lẫn, đường PR, tầm quan trọng đặc trưng
          models/buoc4_<cách chia>_<mô hình>.joblib - mô hình tốt nhất của mỗi cách chia

Nguyên tắc: tham số và ngưỡng chọn trên val; test chỉ dùng để báo cáo.

Chạy: python src/huan_luyen.py --data data/processed/dns_binary.parquet \
          --features reports/features.json --raw data/parquet/DrDoS_DNS.parquet \
          | tee reports/buoc4_huan_luyen.txt
"""
import argparse
import itertools
import joblib
import json
import time
import warnings
from pathlib import Path

import numpy as np
import polars as pl
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, log_loss, precision_recall_curve, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.tree import DecisionTreeClassifier

try:
    from lightgbm import LGBMClassifier
    HAS_LGBM = True
except ImportError:
    HAS_LGBM = False

warnings.filterwarnings("ignore", category=UserWarning)
SPLIT = (0.6, 0.2, 0.2)
KINDS = ["ngau_nhien", "thoi_gian"]
BASE_SEED = 42                       # seed của cột split_ngau_nhien ở Bước 3
GB_NAME = "LightGBM" if HAS_LGBM else "HistGB"
MODELS = ["LogReg", "DecisionTree", "RandomForest", GB_NAME]
# Mô hình cơ sở: một luật một ngưỡng. Nếu chúng đã gần bằng mô hình học máy, học máy thêm được rất ít
RULE_FEATURE = "Fwd Packet Length Min"          # đặc trưng đứng đầu MI ở Bước 3
BASELINES = ["Luat_FwdPktMin", "Cay1Tang"]
ALL_MODELS = BASELINES + MODELS
FEATS = []                                      # gán trong main(), make_model cần để chọn cột cho luật
# Lưới tham số nhỏ: dữ liệu ~36 nghìn dòng train, mỗi lần fit chỉ vài giây
GRID = {
    "LogReg": {"C": [0.01, 0.1, 1, 10]},
    "DecisionTree": {"max_depth": [5, 10, 20, None], "min_samples_leaf": [1, 5, 20]},
    "RandomForest": {"max_depth": [None, 20], "min_samples_leaf": [1, 5],
                     "max_features": ["sqrt", 0.3]},
    "LightGBM": {"num_leaves": [15, 31, 63], "min_child_samples": [20, 50]},
    "HistGB": {"max_leaf_nodes": [15, 31, 63], "min_samples_leaf": [20, 50]},
    "Luat_FwdPktMin": {},
    "Cay1Tang": {},
}
SHORTCUT = ["Inbound", "Init_Win_bytes_forward", "Init_Win_bytes_backward", "Protocol"]


def ablations(feats):
    """Các biến thể bỏ cột. Hai biến thể cuối là phép thử né tránh: kẻ tấn công điều khiển được
    kích thước phản hồi (chọn loại truy vấn), và tốc độ byte phụ thuộc trực tiếp vào kích thước."""
    size = [c for c in feats if feature_group(c) == "kich_thuoc_goi"]
    rate = [c for c in feats if feature_group(c) == "toc_do" and c != "rate_inf"]
    return {
        "bo_Inbound": ["Inbound"],
        "bo_Inbound_InitWin": SHORTCUT[:3],
        "bo_duong_tat": SHORTCUT,
        "bo_kich_thuoc_goi": size,
        "bo_kich_thuoc_va_toc_do": size + rate,
    }


def feature_group(c):
    """Gom đặc trưng theo ý nghĩa, để đo tầm quan trọng của cả nhóm (RQ2)."""
    if c == "Inbound":
        return "Inbound"
    if c.startswith("Init_Win"):
        return "init_win"
    if c.startswith("Bwd") or c in ("Total Backward Packets", "Total Length of Bwd Packets",
                                    "Down/Up Ratio"):
        return "chieu_nguoc"
    if "Packet Length" in c or c == "Total Length of Fwd Packets":
        return "kich_thuoc_goi"
    if c in ("Flow Bytes/s", "Flow Packets/s", "rate_inf"):
        return "toc_do"
    if c == "Flow Duration" or "IAT" in c or c.startswith(("Active", "Idle")):
        return "thoi_gian"
    if c == "Protocol" or "Flag" in c:
        return "giao_thuc_co"
    if c == "Total Fwd Packets":
        return "so_goi_fwd"
    return "khac"


def section(t):
    print("\n" + "=" * 72 + f"\n{t}\n" + "=" * 72, flush=True)


def signed_log(x):
    """log(1+|x|) giữ dấu: nén các cột lệch rất mạnh (Flow Bytes/s ~ 1e9) cho Logistic Regression.
    Giữ dấu để Init_Win_bytes = -1 không thành -inf."""
    return np.sign(x) * np.log1p(np.abs(x))


def select_cols(x, idx):
    return x[:, idx]


def make_model(name, params, seed, jobs):
    # Điền giá trị thiếu bằng trung vị: nằm trong Pipeline nên trung vị chỉ tính trên dữ liệu fit (train)
    imp = ("dien_thieu", SimpleImputer(strategy="median", keep_empty_features=True))
    if name == "Luat_FwdPktMin":
        steps = [imp, ("chon_cot", FunctionTransformer(select_cols, kw_args={"idx": [FEATS.index(RULE_FEATURE)]})),
                 ("mh", DecisionTreeClassifier(max_depth=1, class_weight="balanced", random_state=seed))]
    elif name == "Cay1Tang":
        steps = [imp, ("mh", DecisionTreeClassifier(max_depth=1, class_weight="balanced", random_state=seed))]
    elif name == "LogReg":
        steps = [imp, ("log", FunctionTransformer(signed_log)), ("chuan_hoa", StandardScaler()),
                 ("mh", LogisticRegression(class_weight="balanced", max_iter=5000, **params))]
    elif name == "DecisionTree":
        steps = [imp, ("mh", DecisionTreeClassifier(class_weight="balanced", random_state=seed, **params))]
    elif name == "RandomForest":
        steps = [imp, ("mh", RandomForestClassifier(n_estimators=300, class_weight="balanced",
                                                    n_jobs=jobs, random_state=seed, **params))]
    elif name == "LightGBM":
        steps = [imp, ("mh", LGBMClassifier(n_estimators=400, learning_rate=0.05, subsample=0.8,
                                            subsample_freq=1, colsample_bytree=0.8,
                                            class_weight="balanced", random_state=seed,
                                            n_jobs=jobs, verbose=-1, **params))]
    else:  # HistGB: thay thế khi chưa cài lightgbm
        steps = [imp, ("mh", HistGradientBoostingClassifier(max_iter=400, learning_rate=0.05,
                                                            early_stopping=False,
                                                            class_weight="balanced",
                                                            random_state=seed, **params))]
    return Pipeline(steps)


def grid(name):
    g = GRID[name]
    return [dict(zip(g, v)) for v in itertools.product(*g.values())]


def best_threshold(y, p):
    """Ngưỡng cho F1 lớn nhất trên val, đặt ở ĐIỂM GIỮA khoảng trống giữa hai xác suất liền kề.
    Nếu đặt đúng bằng xác suất của dòng tấn công "khó" nhất trong val (ví dụ 0,9987), chỉ cần một
    dòng test có xác suất 0,998 là bị bỏ sót: lỗi do ngưỡng, không do mô hình."""
    prec, rec, thr = precision_recall_curve(y, p)
    f1 = 2 * prec[:-1] * rec[:-1] / np.maximum(prec[:-1] + rec[:-1], 1e-12)
    t = float(thr[int(np.argmax(f1))])
    lower = p[p < t]
    return (t + float(lower.max())) / 2 if lower.size else t


def metrics(y, p, thr, prefix):
    pred = p >= thr
    tp = int(np.sum(pred & (y == 1))); fp = int(np.sum(pred & (y == 0)))
    fn = int(np.sum(~pred & (y == 1))); tn = int(np.sum(~pred & (y == 0)))
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    out = {"precision": prec, "recall": rec,
           "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
           "fpr": fp / (fp + tn) if fp + tn else 0.0,
           "pr_auc": average_precision_score(y, p) if 0 < y.sum() < len(y) else float("nan"),
           "roc_auc": roc_auc_score(y, p) if 0 < y.sum() < len(y) else float("nan"),
           "accuracy": (tp + tn) / len(y), "tp": tp, "fp": fp, "fn": fn, "tn": tn}
    return {f"{prefix}_{k}": v for k, v in out.items()}


def stratified_split(labels, seed):
    """Giống hệt hàm trong tien_xu_ly.py."""
    rng = np.random.default_rng(seed)
    out = np.empty(len(labels), dtype=object)
    for lab in np.unique(labels):
        idx = np.flatnonzero(labels == lab)
        rng.shuffle(idx)
        a = int(len(idx) * SPLIT[0])
        b = a + int(len(idx) * SPLIT[1])
        out[idx[:a]], out[idx[a:b]], out[idx[b:]] = "train", "val", "test"
    return out


def fit_eval(name, params, seed, jobs, X, y, sp, keep_rows=None):
    """Fit trên train, chọn ngưỡng trên val, đánh giá val và test. keep_rows: mặt nạ dòng dùng để train/val."""
    tr, va, te = sp == "train", sp == "val", sp == "test"
    if keep_rows is not None:
        tr, va = tr & keep_rows, va & keep_rows
    m = make_model(name, params, seed, jobs)
    t0 = time.time()
    m.fit(X[tr], y[tr])
    pv = m.predict_proba(X[va])[:, 1]
    pt = m.predict_proba(X[te])[:, 1]
    thr = best_threshold(y[va], pv)
    row = {"nguong": thr, "giay": round(time.time() - t0, 1)}
    row.update(metrics(y[va], pv, thr, "val"))
    row.update(metrics(y[te], pt, thr, "test"))
    row.update({k: v for k, v in metrics(y[te], pt, 0.5, "test05").items()
                if k in ("test05_recall", "test05_fpr", "test05_f1")})
    return m, row, pt


def fmt_table(rows, cols, title=None):
    df = pl.DataFrame(rows).select(cols)
    df = df.with_columns([pl.col(c).round(4) for c in cols if df[c].dtype == pl.Float64])
    if title:
        print(title)
    print(df)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, type=Path)
    ap.add_argument("--features", required=True, type=Path)
    ap.add_argument("--raw", type=Path, default=None, help="DrDoS_DNS.parquet gốc (chưa khử trùng)")
    ap.add_argument("--raw-sample", type=int, default=200_000, help="số dòng tấn công lấy từ file gốc")
    ap.add_argument("--reports", type=Path, default=Path("reports"))
    ap.add_argument("--models-dir", type=Path, default=Path("models"))
    ap.add_argument("--seeds", type=int, nargs="+", default=[42, 1, 2, 3, 4])
    ap.add_argument("--jobs", type=int, default=2, help="số lõi CPU cho RandomForest/LightGBM")
    args = ap.parse_args()
    (args.reports / "figures").mkdir(parents=True, exist_ok=True)
    args.models_dir.mkdir(parents=True, exist_ok=True)
    pl.Config.set_tbl_rows(60)
    pl.Config.set_tbl_cols(-1)
    pl.Config.set_tbl_width_chars(200)
    pl.Config.set_tbl_hide_dataframe_shape(True)
    pl.Config.set_tbl_hide_column_data_types(True)
    t_start = time.time()

    # ------------------------------------------------------------------ 1. Dữ liệu
    section("1. Dữ liệu")
    finfo = json.load(open(args.features, encoding="utf-8"))
    feats = finfo["features"]
    FEATS[:] = feats
    if RULE_FEATURE not in feats:
        BASELINES.remove("Luat_FwdPktMin"); ALL_MODELS.remove("Luat_FwdPktMin")
    d = pl.read_parquet(args.data)
    X = d.select([pl.col(c).cast(pl.Float64) for c in feats]).to_numpy()
    labels = d["Label"].to_numpy()
    y = (labels != "BENIGN").astype(int)
    nghi = d["nghi_sai_nhan"].to_numpy().astype(bool)
    splits = {k: d[f"split_{k}"].to_numpy().astype(str) for k in KINDS}
    print(f"{d.height:,} dòng, {len(feats)} đặc trưng; mô hình boosting: {GB_NAME}")
    print(f"Ô thiếu (null) trong ma trận đặc trưng: {int(np.isnan(X).sum()):,}")
    for k in KINDS:
        print(f"\nsplit_{k}:")
        print(d.group_by(f"split_{k}", "Label").len()
               .pivot(on="Label", index=f"split_{k}", values="len").sort(f"split_{k}"))
    same = np.array_equal(stratified_split(labels, BASE_SEED).astype(str), splits["ngau_nhien"])
    print(f"\nTái tạo split_ngau_nhien bằng seed {BASE_SEED}: {'khớp' if same else 'KHÔNG khớp'}"
          " (khớp thì các seed khác ở mục 4 được chia đúng cùng một cách)")

    # ------------------------------------------------------------------ 2. Chọn tham số trên val
    section("2. Chọn tham số trên val (seed 42, đủ đặc trưng, theo PR-AUC val)")
    best = {}
    for k in KINDS:
        for name in ALL_MODELS:
            cands = []
            for p in grid(name):
                _, row, _ = fit_eval(name, p, BASE_SEED, args.jobs, X, y, splits[k])
                cands.append((row["val_pr_auc"], row["val_f1"], p))
            cands.sort(key=lambda c: (-c[0], -c[1]))
            best[(k, name)] = cands[0][2]
            print(f"{k:<11} {name:<13} {len(cands):>2} cấu hình -> tốt nhất {cands[0][2]} "
                  f"(val PR-AUC {cands[0][0]:.4f}, val F1 {cands[0][1]:.4f})", flush=True)

    # ------------------------------------------------------------------ 3. Kết quả chính
    section("3. Kết quả chính trên test (seed 42, ngưỡng chọn trên val)")
    all_rows, pred_parts, fitted, chosen = [], [], {}, {}
    cols = ["mo_hinh", "nguong", "val_f1", "test_precision", "test_recall", "test_f1", "test_fpr",
            "test_pr_auc", "test_fp", "test_fn", "test05_f1"]
    extra = [c for c in ["Protocol", "Fwd Packet Length Max"] if c in d.columns]
    for k in KINDS:
        rows = []
        for name in ALL_MODELS:
            m, row, pt = fit_eval(name, best[(k, name)], BASE_SEED, args.jobs, X, y, splits[k])
            row = {"thi_nghiem": "day_du", "split": k, "mo_hinh": name, "seed": BASE_SEED, **row}
            rows.append(row)
            fitted[(k, name)] = m
            te = splits[k] == "test"
            pred_parts.append(d.filter(pl.Series(te)).select(
                "h", "Label", "source_file", "nghi_sai_nhan", "xung_dot_tan_cong", "so_ban_trung", *extra)
                .with_columns(pl.lit(k).alias("split"), pl.lit(name).alias("mo_hinh"),
                              pl.Series("xac_suat", pt), pl.lit(row["nguong"]).alias("nguong"),
                              pl.Series("du_doan", (pt >= row["nguong"]).astype(int))))
        all_rows += rows
        fmt_table(rows, cols, f"\nsplit_{k}:")
        print("test05_f1: F1 trên test nếu dùng ngưỡng mặc định 0,5 thay vì ngưỡng chọn trên val.")
        # Mô hình "tốt nhất" chọn theo val (không nhìn test), chỉ trong các mô hình học máy
        b = max((r for r in rows if r["mo_hinh"] in MODELS), key=lambda r: (r["val_f1"], r["val_pr_auc"]))
        chosen[k] = b["mo_hinh"]
        print(f"-> Mô hình chọn theo val: {b['mo_hinh']}")
    preds = pl.concat(pred_parts)

    # McNemar: hai mô hình chênh nhau vài lỗi có phải do ngẫu nhiên không?
    from scipy.stats import binomtest
    print("\nKiểm định McNemar trên test: mô hình được chọn so với từng mô hình khác")
    print("(b = chỉ mô hình được chọn đúng; c = chỉ mô hình kia đúng; p < 0,05 mới coi là khác thật)")
    mc_rows = []
    for k in KINDS:
        ok = {n: (preds.filter((pl.col("split") == k) & (pl.col("mo_hinh") == n))
                  .select(pl.col("du_doan") == (pl.col("Label") != "BENIGN").cast(pl.Int64))
                  .to_series().to_numpy()) for n in ALL_MODELS}
        for n in ALL_MODELS:
            if n == chosen[k]:
                continue
            b_ = int(np.sum(ok[chosen[k]] & ~ok[n])); c_ = int(np.sum(~ok[chosen[k]] & ok[n]))
            pv = binomtest(min(b_, c_), b_ + c_, 0.5).pvalue if b_ + c_ else 1.0
            mc_rows.append({"split": k, "duoc_chon": chosen[k], "so_voi": n, "b": b_, "c": c_,
                            "p_value": round(float(pv), 4)})
    print(pl.DataFrame(mc_rows))
    preds.write_parquet(args.reports / "buoc4_du_doan_test.parquet")

    # Phân tích nhanh lỗi của mô hình được chọn
    print("\nRecall trên dòng DrDoS_DNS của test, theo cờ (mô hình chọn theo val):")
    for k in KINDS:
        sub = preds.filter((pl.col("split") == k) & (pl.col("mo_hinh") == chosen[k]))
        att = sub.filter(pl.col("Label") != "BENIGN")
        for flag in ["xung_dot_tan_cong", "nghi_sai_nhan"]:
            print(f"  {k}/{chosen[k]} theo {flag}:")
            print(att.group_by(flag).agg(pl.len().alias("so_dong"),
                                         pl.col("du_doan").mean().round(4).alias("recall"))
                     .sort(flag))
        print(f"  {k}/{chosen[k]} FPR của BENIGN theo file gốc:")
        print(sub.filter(pl.col("Label") == "BENIGN").group_by("source_file")
                 .agg(pl.len().alias("so_dong"), pl.col("du_doan").sum().alias("fp"),
                      pl.col("du_doan").mean().round(4).alias("fpr")).sort("source_file"))
        if len(extra) == 2:
            # Lưu lượng hợp lệ dễ bị báo nhầm nhất: UDP với gói lớn (QUIC, DNSSEC, video...)
            big = sub.filter((pl.col("Label") == "BENIGN") & (pl.col("Protocol") == 17)
                             & (pl.col("Fwd Packet Length Max") >= 1000))
            print(f"  {k}/{chosen[k]} BENIGN là UDP có gói >= 1.000 byte: {big.height} dòng trên test, "
                  f"bị báo nhầm {int(big['du_doan'].sum()) if big.height else 0}")
    if len(extra) == 2:
        nb = d.filter((pl.col("Label") == "BENIGN") & (pl.col("Protocol") == 17)
                      & (pl.col("Fwd Packet Length Max") >= 1000)).height
        print(f"Toàn bộ tập: {nb:,} / {int((y == 0).sum()):,} dòng BENIGN là UDP gói >= 1.000 byte. "
              "Số này nhỏ thì FPR đo được chưa phản ánh mạng thật có nhiều UDP gói lớn hợp lệ.")

    for k in KINDS:
        joblib.dump(fitted[(k, chosen[k])], args.models_dir / f"buoc4_{k}_{chosen[k]}.joblib")

    # ------------------------------------------------------------------ 4. Nhiều seed
    section(f"4. Độ ổn định qua {len(args.seeds)} seed {args.seeds} (trung bình ± độ lệch chuẩn trên test)")
    print("split_ngau_nhien: mỗi seed chia lại tập (cùng tỉ lệ) và đổi seed mô hình.")
    print("split_thoi_gian : giữ nguyên cách chia, chỉ đổi seed mô hình.")
    seed_rows = []
    for k in KINDS:
        for s in args.seeds:
            sp = splits[k] if (k == "thoi_gian" or s == BASE_SEED) else stratified_split(labels, s).astype(str)
            for name in ALL_MODELS:
                if s == BASE_SEED:
                    r = next(r for r in all_rows if r["split"] == k and r["mo_hinh"] == name
                             and r["thi_nghiem"] == "day_du")
                else:
                    _, r, _ = fit_eval(name, best[(k, name)], s, args.jobs, X, y, sp)
                    r = {"thi_nghiem": "nhieu_seed", "split": k, "mo_hinh": name, "seed": s, **r}
                    all_rows.append(r)
                seed_rows.append(r)
        print(f"  xong {k}", flush=True)
    sdf = pl.DataFrame(seed_rows)
    agg = []
    for c in ["test_f1", "test_recall", "test_fpr", "test_pr_auc"]:
        agg += [pl.col(c).mean().round(4).alias(f"{c}_tb"), pl.col(c).std().round(4).alias(f"{c}_dlc")]
    print(sdf.group_by("split", "mo_hinh", maintain_order=True).agg(agg))

    # ------------------------------------------------------------------ 5. Thí nghiệm phụ
    section("5. Thí nghiệm phụ (seed 42, tham số của mục 2)")
    abl_rows = []
    te_clean = {k: (splits[k] == "test") & ~nghi for k in KINDS}
    for k in KINDS:
        for name in MODELS:
            base = next(r for r in all_rows if r["split"] == k and r["mo_hinh"] == name
                        and r["thi_nghiem"] == "day_du")
            variants = [("day_du", feats, None)]
            variants.append(("bo_nghi_sai_nhan", feats, ~nghi))
            variants += [(v, [c for c in feats if c not in drop], None) for v, drop in ablations(feats).items()]
            for v, fs, keep in variants:
                idx = [feats.index(c) for c in fs]
                Xv = X[:, idx]
                if v == "day_du":
                    m, r = fitted[(k, name)], base
                else:
                    m, r, _ = fit_eval(name, best[(k, name)], BASE_SEED, args.jobs, Xv, y, splits[k], keep)
                    r = {"thi_nghiem": v, "split": k, "mo_hinh": name, "seed": BASE_SEED, **r}
                    all_rows.append(r)
                # Đánh giá thêm trên test đã bỏ dòng nghi_sai_nhan (cùng ngưỡng)
                pc = m.predict_proba(Xv[te_clean[k]])[:, 1]
                rc = metrics(y[te_clean[k]], pc, r["nguong"], "testsach")
                abl_rows.append({"split": k, "mo_hinh": name, "thi_nghiem": v,
                                 "so_dac_trung": len(fs), "test_f1": r["test_f1"],
                                 "test_recall": r["test_recall"], "test_fpr": r["test_fpr"],
                                 "test_pr_auc": r["test_pr_auc"],
                                 "testsach_f1": rc["testsach_f1"]})
        print(f"  xong {k}", flush=True)
    fmt_table(abl_rows, ["split", "mo_hinh", "thi_nghiem", "so_dac_trung", "test_f1", "test_recall",
                         "test_fpr", "test_pr_auc", "testsach_f1"])
    print("testsach_f1: F1 trên test sau khi bỏ các dòng nghi_sai_nhan (cùng mô hình, cùng ngưỡng).")
    print("bo_nghi_sai_nhan: bỏ các dòng nghi_sai_nhan khỏi train và val; test giữ nguyên.")
    for v, drop in ablations(feats).items():
        print(f"  {v}: bỏ {[c for c in drop if c in feats]}")

    # ------------------------------------------------------------------ 6. Tầm quan trọng đặc trưng
    section("6. Tầm quan trọng đặc trưng so với mutual information (split_ngau_nhien, đo trên val)")
    k = "ngau_nhien"
    va = splits[k] == "val"
    mi = finfo.get("mutual_info", {})
    names_imp = ["RandomForest"] + ([chosen[k]] if chosen[k] != "RandomForest" else [])
    imp_rows = []
    for name in names_imp:
        mdl = fitted[(k, name)]
        # Thang đo log loss: nhạy hơn PR-AUC khi PR-AUC đã gần 1
        pi = permutation_importance(mdl, X[va], y[va], scoring="neg_log_loss",
                                    n_repeats=5, random_state=BASE_SEED, n_jobs=1)
        mdi = (mdl.named_steps["mh"].feature_importances_ if name == "RandomForest"
               else np.full(len(feats), np.nan))
        for c, mu, sd, g in zip(feats, pi.importances_mean, pi.importances_std, mdi):
            imp_rows.append({"mo_hinh": name, "dac_trung": c, "nhom": feature_group(c),
                             "perm_tb": float(mu), "perm_dlc": float(sd), "mdi": float(g),
                             "mi": mi.get(c, float("nan"))})
    imp = pl.DataFrame(imp_rows)
    imp.write_csv(args.reports / "buoc4_tam_quan_trong.csv")
    from scipy.stats import spearmanr
    for name in names_imp:
        s = imp.filter(pl.col("mo_hinh") == name).sort("perm_tb", descending=True)
        rho = spearmanr(s["perm_tb"].to_numpy(), s["mi"].to_numpy(), nan_policy="omit").statistic
        s = s.with_columns(pl.Series("hang_perm", np.arange(1, s.height + 1)),
                           pl.col("mi").rank(descending=True, method="min").cast(pl.Int32).alias("hang_mi"))
        print(f"\n{name}: top 15 theo permutation importance (log loss trên val tăng bao nhiêu khi xáo một cột)")
        cols_show = ["hang_perm", "dac_trung", "nhom", pl.col("perm_tb").round(5), pl.col("perm_dlc").round(5)]
        if name == "RandomForest":
            cols_show.append(pl.col("mdi").round(4))
        print(s.head(15).select(*cols_show, "hang_mi", pl.col("mi").round(4)))
        print(f"Tương quan hạng Spearman giữa permutation importance và MI: {rho:.3f}")
        print(f"Số đặc trưng có tầm quan trọng ≈ 0 (< 1e-4): {s.filter(pl.col('perm_tb') < 1e-4).height}"
              f"/{s.height}")

    # Xáo trộn CẢ NHÓM cột cùng lúc: các cột tương quan không còn "che" cho nhau
    groups = {}
    for i, c in enumerate(feats):
        groups.setdefault(feature_group(c), []).append(i)
    print("\nThành phần các nhóm:")
    for g, idx in groups.items():
        print(f"  {g:<14} ({len(idx):>2}): {', '.join(feats[i] for i in idx)}")
    grp_rows = []
    rng = np.random.default_rng(BASE_SEED)
    for kk, name in [(kk, n) for kk in KINDS
                     for n in (["RandomForest"] + ([chosen[kk]] if chosen[kk] != "RandomForest" else []))]:
        mdl = fitted[(kk, name)]
        vv = splits[kk] == "val"
        Xv, yv = X[vv], y[vv]
        p0 = mdl.predict_proba(Xv)[:, 1]
        ll0, ap0 = log_loss(yv, p0, labels=[0, 1]), average_precision_score(yv, p0)
        for g, idx in groups.items():
            dll, dap = [], []
            for _ in range(5):
                Xp = Xv.copy()
                Xp[:, idx] = Xv[rng.permutation(len(Xv))][:, idx]
                p = mdl.predict_proba(Xp)[:, 1]
                dll.append(log_loss(yv, p, labels=[0, 1]) - ll0)
                dap.append(ap0 - average_precision_score(yv, p))
            grp_rows.append({"split": kk, "mo_hinh": name, "nhom": g, "so_cot": len(idx),
                             "tang_log_loss": float(np.mean(dll)), "giam_pr_auc": float(np.mean(dap))})
    gdf = pl.DataFrame(grp_rows).sort("split", "mo_hinh", "tang_log_loss", descending=[False, False, True])
    print("\nXáo trộn theo nhóm, đo trên val của từng cách chia (trung bình 5 lần):")
    print(gdf.with_columns(pl.col("tang_log_loss").round(4), pl.col("giam_pr_auc").round(4)))
    gdf.write_csv(args.reports / "buoc4_tam_quan_trong_nhom.csv")

    # ------------------------------------------------------------------ 7. Thổi phồng điểm số
    section("7. Mức thổi phồng khi KHÔNG khử trùng (dữ liệu gốc DrDoS_DNS.parquet)")
    if args.raw is None or not args.raw.exists():
        print("Bỏ qua (không có --raw hoặc không thấy file).")
    else:
        raw_feats = [c for c in feats if c != "rate_inf"]
        n_att = (pl.scan_parquet(args.raw).filter(pl.col("Label") != "BENIGN")
                   .select(pl.len()).collect().item())
        step = max(1, n_att // args.raw_sample)
        rate = ["Flow Bytes/s", "Flow Packets/s"]
        raw = (pl.scan_parquet(args.raw).select(raw_feats + ["Label"]).with_row_index("_i")
                 .filter((pl.col("Label") == "BENIGN") | (pl.col("_i") % step == 0))
                 .with_columns(pl.any_horizontal([pl.col(c).is_infinite() | pl.col(c).is_null()
                                                  for c in rate]).alias("rate_inf"),
                               *[pl.when(pl.col(c).is_infinite()).then(None).otherwise(pl.col(c)).alias(c)
                                 for c in rate])
                 .drop("_i").collect(engine="streaming"))
        Xr = raw.select([pl.col(c).cast(pl.Float64) for c in feats]).to_numpy()
        lr_ = raw["Label"].to_numpy()
        yr = (lr_ != "BENIGN").astype(int)
        spr = stratified_split(lr_, BASE_SEED).astype(str)
        hr = raw.select(pl.struct(feats).hash(seed=0)).to_series().to_numpy()
        trh = set(hr[spr == "train"].tolist())
        overlap = np.mean([h in trh for h in hr[spr == "test"]])
        print(f"Lấy mẫu: mọi BENIGN + 1/{step} dòng tấn công -> {raw.height:,} dòng "
              f"(BENIGN {int((yr == 0).sum()):,}, tấn công {int(yr.sum()):,}); chia ngẫu nhiên 60/20/20")
        print(f"Tỉ lệ dòng test có vector giống hệt một dòng train: {overlap:.2%}")
        moi = np.array([h not in trh for h in hr], dtype=bool) & (spr == "test")
        print(f"Dòng test có vector CHƯA từng xuất hiện trong train: {int(moi.sum()):,} "
              f"(BENIGN {int((moi & (yr == 0)).sum()):,}, tấn công {int((moi & (yr == 1)).sum()):,})")
        print(f"Accuracy của mô hình 'luôn đoán tấn công' trên test gốc: {yr[spr == 'test'].mean():.2%}")
        infl = []
        for name in ALL_MODELS:
            m_raw, r, _ = fit_eval(name, best[("ngau_nhien", name)], BASE_SEED, args.jobs, Xr, yr, spr)
            base = next(x for x in all_rows if x["split"] == "ngau_nhien" and x["mo_hinh"] == name
                        and x["thi_nghiem"] == "day_du")
            all_rows.append({"thi_nghiem": "chua_khu_trung", "split": "ngau_nhien", "mo_hinh": name,
                             "seed": BASE_SEED, **r})
            # Cùng mô hình, cùng ngưỡng, chỉ chấm trên các vector test chưa từng thấy khi train
            pm = m_raw.predict_proba(Xr[moi])[:, 1] >= r["nguong"]
            ym = yr[moi]
            rec_moi = float(pm[ym == 1].mean()) if (ym == 1).any() else float("nan")
            fpr_moi = float(pm[ym == 0].mean()) if (ym == 0).any() else float("nan")
            infl.append({"mo_hinh": name, "goc_accuracy": r["test_accuracy"],
                         "goc_recall": r["test_recall"], "goc_fpr": r["test_fpr"],
                         "goc_fp_tren_benign": f"{r['test_fp']}/{r['test_fp'] + r['test_tn']}",
                         "goc_moi_recall": rec_moi, "goc_moi_fpr": fpr_moi,
                         "khu_trung_recall": base["test_recall"], "khu_trung_fpr": base["test_fpr"]})
        fmt_table(infl, list(infl[0].keys()))
        print("goc_*      : train và test lấy từ dữ liệu chưa khử trùng (cách nhiều bài báo làm).")
        print("goc_moi_*  : cùng mô hình đó, chỉ chấm trên các vector test chưa từng thấy khi train.")
        print("khu_trung_*: kết quả mục 3.")
        print("Chỉ so sánh Recall và FPR: hai chỉ số này không phụ thuộc tỉ lệ lớp. Precision, F1 và")
        print("accuracy thì có, mà tỉ lệ BENIGN ở dữ liệu gốc (~1,6%) khác hẳn sau khử trùng (~41%).")

    # ------------------------------------------------------------------ 8. Lưu và vẽ hình
    section("8. Lưu kết quả và vẽ hình")
    pl.DataFrame(all_rows).write_csv(args.reports / "buoc4_ket_qua.csv")
    with open(args.reports / "buoc4_tham_so.json", "w", encoding="utf-8") as f:
        json.dump({"best_params": {f"{k}/{n}": p for (k, n), p in best.items()},
                   "mo_hinh_chon_theo_val": chosen, "boosting": GB_NAME, "seeds": args.seeds,
                   "ablation": ablations(feats)},
                  f, ensure_ascii=False, indent=2, default=str)

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, axes = plt.subplots(2, len(ALL_MODELS), figsize=(3.6 * len(ALL_MODELS), 7.5))
    for i, k in enumerate(KINDS):
        for j, name in enumerate(ALL_MODELS):
            r = next(r for r in all_rows if r["split"] == k and r["mo_hinh"] == name
                     and r["thi_nghiem"] == "day_du")
            cm = np.array([[r["test_tn"], r["test_fp"]], [r["test_fn"], r["test_tp"]]])
            ax = axes[i, j]
            ax.imshow(cm / cm.sum(axis=1, keepdims=True), cmap="Blues", vmin=0, vmax=1)
            for a in range(2):
                for b in range(2):
                    ax.text(b, a, f"{cm[a, b]:,}", ha="center", va="center",
                            color="white" if cm[a, b] / cm[a].sum() > 0.5 else "black")
            ax.set_xticks([0, 1], ["BENIGN", "DNS"]); ax.set_yticks([0, 1], ["BENIGN", "DNS"])
            ax.set_title(f"{k} / {name}\nF1={r['test_f1']:.4f} FPR={r['test_fpr']:.4f}", fontsize=9)
            ax.set_xlabel("Dự đoán"); ax.set_ylabel("Thực tế")
    fig.tight_layout(); fig.savefig(args.reports / "figures" / "buoc4_ma_tran_nham_lan.png", dpi=130)
    plt.close(fig)

    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5))
    for ax, k in zip(axes, KINDS):
        for name in ALL_MODELS:
            s = preds.filter((pl.col("split") == k) & (pl.col("mo_hinh") == name))
            yt = (s["Label"] != "BENIGN").to_numpy().astype(int)
            pr, rc, _ = precision_recall_curve(yt, s["xac_suat"].to_numpy())
            ax.plot(rc, pr, label=f"{name} (AP={average_precision_score(yt, s['xac_suat'].to_numpy()):.4f})")
        ax.set_xlabel("Recall"); ax.set_ylabel("Precision"); ax.set_title(f"Đường PR trên test - split_{k}")
        ax.set_ylim(min(0.5, ax.get_ylim()[0]), 1.01); ax.legend(fontsize=8); ax.grid(alpha=0.3)
    fig.tight_layout(); fig.savefig(args.reports / "figures" / "buoc4_duong_pr.png", dpi=130)
    plt.close(fig)

    s = imp.filter(pl.col("mo_hinh") == "RandomForest").sort("perm_tb", descending=True).head(15)
    fig, axes = plt.subplots(1, 2, figsize=(12, 5.5), sharey=True)
    names = s["dac_trung"].to_list()[::-1]
    axes[0].barh(names, s["perm_tb"].to_numpy()[::-1], xerr=s["perm_dlc"].to_numpy()[::-1])
    axes[0].set_title("Permutation importance (RandomForest, val, tăng log loss)")
    axes[1].barh(names, s["mi"].to_numpy()[::-1], color="tab:orange")
    axes[1].set_title("Mutual information (Bước 3, train)")
    fig.tight_layout(); fig.savefig(args.reports / "figures" / "buoc4_tam_quan_trong.png", dpi=130)
    plt.close(fig)

    section("Hoàn tất")
    print(f"Tổng thời gian: {(time.time() - t_start) / 60:.1f} phút")
    for p in ["buoc4_ket_qua.csv", "buoc4_tham_so.json", "buoc4_du_doan_test.parquet",
              "buoc4_tam_quan_trong.csv", "figures/buoc4_ma_tran_nham_lan.png",
              "figures/buoc4_duong_pr.png", "figures/buoc4_tam_quan_trong.png"]:
        print(f"- {args.reports / p}")
    for k in KINDS:
        print(f"- {args.models_dir / f'buoc4_{k}_{chosen[k]}.joblib'}")


if __name__ == "__main__":
    main()