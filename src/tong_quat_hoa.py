"""
Bước 5 - Thí nghiệm tổng quát hóa (RQ3) và các kiểm tra còn lại từ Bước 4.

Đầu vào : data/processed/clean_all.parquet, data/processed/dns_binary.parquet   (Bước 3)
          reports/features.json (Bước 3), reports/buoc4_tham_so.json (Bước 4)
          data/parquet_0311/*.parquet (tuỳ chọn, --day2-dir): dữ liệu ngày 03-11
Đầu ra  : reports/buoc5_ablation.csv      - ablation kết hợp trên DNS so với BENIGN
          reports/buoc5_nham_lan.csv      - ma trận nhầm lẫn đa lớp (8 lớp)
          reports/buoc5_chuyen_giao.csv   - học trên 1 giao thức, kiểm tra trên giao thức khác
          reports/buoc5_lopo.csv          - leave-one-protocol-out
          reports/buoc5_ngay_0311.csv     - kiểm tra trên ngày 03-11
          reports/figures/buoc5_*.png

Dùng lại các hàm của src/huan_luyen.py (cùng thư mục). Tham số mô hình lấy từ Bước 4.

Chạy: python src/tong_quat_hoa.py --day2-dir data/parquet_0311 --jobs 2 \
          | tee reports/buoc5_tong_quat_hoa.txt
"""
import argparse
import json
import time
import warnings
from pathlib import Path

import numpy as np
import polars as pl
from sklearn.metrics import confusion_matrix, f1_score

import huan_luyen as hl

warnings.filterwarnings("ignore", category=UserWarning)
REFL = ["DNS", "LDAP", "MSSQL", "NetBIOS", "NTP", "SNMP", "SSDP"]   # 7 giao thức phản xạ của 01-12
SPLIT_KIND = "ngau_nhien"
RATE_COLS = ["Flow Bytes/s", "Flow Packets/s"]
ATTACKER_IP = "172.16.0.5"


def proto_of(label: str) -> str:
    return "BENIGN" if label == "BENIGN" else label.replace("DrDoS_", "")


def load_params(path, name):
    d = json.load(open(path, encoding="utf-8"))["best_params"]
    return d.get(f"{SPLIT_KIND}/{name}", {})


def to_X(df, feats):
    return df.select([pl.col(c).cast(pl.Float64) for c in feats]).to_numpy()


def recall_of(pred, mask):
    return float(pred[mask].mean()) if mask.any() else float("nan")


def recall_flow(pred, mask, w):
    return float((pred[mask] * w[mask]).sum() / w[mask].sum()) if mask.any() else float("nan")


def fit_binary(name, params, seed, jobs, X, y, tr, va):
    """Fit trên tr, chọn ngưỡng trên va. Trả về (mô hình, ngưỡng, xác suất trên toàn bộ X)."""
    m = hl.make_model(name, params, seed, jobs)
    m.fit(X[tr], y[tr])
    p = m.predict_proba(X)[:, 1]
    return m, hl.best_threshold(y[va], p[va]), p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--clean", type=Path, default=Path("data/processed/clean_all.parquet"))
    ap.add_argument("--dns", type=Path, default=Path("data/processed/dns_binary.parquet"))
    ap.add_argument("--features", type=Path, default=Path("reports/features.json"))
    ap.add_argument("--params", type=Path, default=Path("reports/buoc4_tham_so.json"))
    ap.add_argument("--day2-dir", type=Path, default=None, help="thư mục Parquet ngày 03-11")
    ap.add_argument("--reports", type=Path, default=Path("reports"))
    ap.add_argument("--cap", type=int, default=40_000, help="số vector tối đa mỗi giao thức tấn công")
    ap.add_argument("--models", nargs="+", default=["LogReg", hl.GB_NAME],
                    help="mô hình cho mục 3 và 5; thêm RandomForest nếu có thời gian (chậm hơn nhiều)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--jobs", type=int, default=2)
    args = ap.parse_args()
    (args.reports / "figures").mkdir(parents=True, exist_ok=True)
    pl.Config.set_tbl_rows(80)
    pl.Config.set_tbl_cols(-1)
    pl.Config.set_tbl_width_chars(200)
    pl.Config.set_tbl_hide_dataframe_shape(True)
    pl.Config.set_tbl_hide_column_data_types(True)
    t0 = time.time()
    feats = json.load(open(args.features, encoding="utf-8"))["features"]
    hl.FEATS[:] = feats
    P = {n: load_params(args.params, n) for n in args.models}
    gb = hl.GB_NAME
    P.setdefault(gb, load_params(args.params, gb))
    P.setdefault("RandomForest", load_params(args.params, "RandomForest"))

    # ================================================================== 1. Dữ liệu
    hl.section("1. Dữ liệu (clean_all.parquet) và kiểm tra URG Flag Count")
    need = ["h", "Label", "nghi_sai_nhan", "so_ban_trung"] + feats
    lf = pl.scan_parquet(args.clean).select(need).with_columns(
        pl.col("Label").map_elements(proto_of, return_dtype=pl.String).alias("proto"))
    cnt = (lf.group_by("proto").agg(pl.len().alias("so_vector"),
                                    pl.col("so_ban_trung").sum().alias("so_flow_goc"),
                                    pl.col("nghi_sai_nhan").sum().alias("nghi_sai_nhan"))
             .sort("proto").collect())
    print(cnt)
    found = set(cnt["proto"].to_list())
    refl = [p for p in REFL if p in found]
    if missing := [p for p in REFL if p not in found]:
        print(f"CẢNH BÁO: không thấy giao thức {missing}; các thí nghiệm sẽ bỏ qua chúng")
    print(f"Giao thức phản xạ dùng: {refl}. Không dùng: "
          f"{sorted(found - set(refl) - {'BENIGN'})} (UDP flood không phải phản xạ)")

    # Vector giống hệt nhau giữa các giao thức phản xạ (trên toàn bộ dữ liệu, trước khi lấy mẫu)
    hp = lf.filter(pl.col("proto").is_in(refl)).select("h", "proto").collect()
    pair = (hp.join(hp, on="h", suffix="_khac").filter(pl.col("proto") != pl.col("proto_khac"))
              .group_by("proto", "proto_khac").agg(pl.len().alias("so_vector_trung")))
    multi_h = hp.group_by("h").agg(pl.col("proto").n_unique().alias("k")).filter(pl.col("k") > 1)["h"]
    del hp
    tot = cnt.select("proto", "so_vector")
    pair = pair.join(tot, on="proto").with_columns(
        (pl.col("so_vector_trung") / pl.col("so_vector")).round(4).alias("ti_le"))
    print("\nVector giống hệt giữa hai giao thức (trên toàn bộ dữ liệu). Dòng DNS:")
    print(pair.filter(pl.col("proto") == "DNS").sort("so_vector_trung", descending=True))
    mat = (pair.pivot(on="proto_khac", index="proto", values="ti_le").sort("proto"))
    print("\nTỉ lệ vector của giao thức (hàng) cũng xuất hiện ở giao thức (cột):")
    print(mat.select(["proto"] + [c for c in refl if c in mat.columns]).fill_null(0))

    print("\nURG Flag Count theo nhãn và giao thức (6 = TCP, 17 = UDP):")
    print(lf.group_by("proto", "Protocol").agg(
        pl.len().alias("so_vector"), pl.col("URG Flag Count").mean().round(4).alias("tb_URG"),
        (pl.col("URG Flag Count") > 0).mean().round(4).alias("ti_le_URG_khac_0"))
        .sort("proto", "Protocol").collect()) if "URG Flag Count" in feats else print("(không có cột)")

    # Lấy mẫu: BENIGN và DNS lấy toàn bộ, giữ đúng cách chia của Bước 3/4; giao thức khác tối đa --cap
    dns_split = pl.read_parquet(args.dns, columns=["h", "Label", f"split_{SPLIT_KIND}"]).rename(
        {f"split_{SPLIT_KIND}": "split"})
    parts = []
    for pr in ["BENIGN"] + refl:
        df = lf.filter(pl.col("proto") == pr).collect()
        if pr not in ("BENIGN", "DNS") and df.height > args.cap:
            df = df.sort("h").sample(args.cap, seed=args.seed)
        if pr in ("BENIGN", "DNS"):
            df = df.join(dns_split, on=["h", "Label"], how="left")
        else:
            df = df.sort("h").with_columns(pl.Series(
                "split", hl.stratified_split(np.full(df.height, pr), args.seed).astype(str)))
        parts.append(df)
    data = pl.concat(parts, how="vertical_relaxed").with_columns(
        pl.col("h").is_in(multi_h.implode()).alias("trung_giao_thuc_khac"))
    del parts
    if data["split"].null_count():
        raise SystemExit("Có dòng BENIGN/DNS không tìm thấy trong dns_binary.parquet: "
                         "clean_all và dns_binary không cùng một lần chạy Bước 3")
    print("\nSau lấy mẫu (số vector theo tập):")
    print(data.group_by("proto", "split").len().pivot(on="split", index="proto", values="len")
              .sort("proto").select("proto", "train", "val", "test"))
    X = to_X(data, feats)
    proto = data["proto"].to_numpy()
    sp = data["split"].to_numpy()
    nghi = data["nghi_sai_nhan"].to_numpy().astype(bool)
    trung = data["trung_giao_thuc_khac"].to_numpy().astype(bool)
    w = data["so_ban_trung"].to_numpy().astype(float)
    ben = proto == "BENIGN"
    y_att = (~ben).astype(int)

    # ================================================================== 2. Ablation kết hợp
    hl.section("2. Ablation kết hợp trên DNS so với BENIGN (bổ sung Bước 4, seed 42)")
    d = pl.read_parquet(args.dns)
    Xd = to_X(d, feats)
    yd = (d["Label"] != "BENIGN").to_numpy().astype(int)
    nd = d["nghi_sai_nhan"].to_numpy().astype(bool)
    size = [c for c in feats if hl.feature_group(c) == "kich_thuoc_goi"]
    short = [c for c in hl.SHORTCUT + ["URG Flag Count"] if c in feats]
    variants = {
        "day_du": [],
        "bo_duong_tat_URG": short,
        "bo_duong_tat_URG_kich_thuoc": short + size,
        "chi_nhom_thoi_gian": [c for c in feats if hl.feature_group(c) != "thoi_gian"],
    }
    for v, drop in variants.items():
        print(f"  {v}: bỏ {len(drop)} cột -> còn {len(feats) - len(drop)}")
    abl = []
    for k in hl.KINDS:
        spd = d[f"split_{k}"].to_numpy().astype(str)
        te_clean = (spd == "test") & ~nd
        for name in ["RandomForest", gb]:
            prm = json.load(open(args.params, encoding="utf-8"))["best_params"].get(f"{k}/{name}", {})
            for v, drop in variants.items():
                idx = [feats.index(c) for c in feats if c not in drop]
                m, r, _ = hl.fit_eval(name, prm, args.seed, args.jobs, Xd[:, idx], yd, spd)
                pc = m.predict_proba(Xd[te_clean][:, idx])[:, 1]
                rc = hl.metrics(yd[te_clean], pc, r["nguong"], "s")
                abl.append({"split": k, "mo_hinh": name, "bien_the": v, "so_dac_trung": len(idx),
                            "test_f1": r["test_f1"], "test_recall": r["test_recall"],
                            "test_fpr": r["test_fpr"], "test_fp": r["test_fp"], "test_fn": r["test_fn"],
                            "testsach_f1": rc["s_f1"], "testsach_recall": rc["s_recall"]})
        print(f"  xong {k}", flush=True)
    hl.fmt_table(abl, list(abl[0].keys()))
    print("testsach_*: trên test đã bỏ dòng nghi_sai_nhan (cùng mô hình, cùng ngưỡng).")
    pl.DataFrame(abl).write_csv(args.reports / "buoc5_ablation.csv")
    del d, Xd

    # ================================================================== 3. Nhầm lẫn đa lớp
    hl.section(f"3. Phân loại đa lớp {len(refl) + 1} lớp: DNS bị nhầm với giao thức nào? (test)")
    classes = ["BENIGN"] + refl
    tr, te = sp == "train", sp == "test"
    cm_rows, cm_store = [], {}
    mc_models = [n for n in args.models if n not in ("LogReg", gb)] + [gb]
    for name in mc_models:
        m = hl.make_model(name, P[name], args.seed, args.jobs)
        m.fit(X[tr], proto[tr])
        pred = m.predict(X[te])
        cm = confusion_matrix(proto[te], pred, labels=classes)
        cmn = cm / cm.sum(axis=1, keepdims=True)
        cm_store[name] = (cm, cmn)
        print(f"\n{name}: macro F1 = {f1_score(proto[te], pred, labels=classes, average='macro'):.4f}")
        print("Hàng = nhãn thật, cột = dự đoán, giá trị = tỉ lệ theo hàng (%)")
        tbl = pl.DataFrame({"that \\ du_doan": classes,
                            **{c: np.round(cmn[:, j] * 100, 2) for j, c in enumerate(classes)}})
        print(tbl)
        for i, a in enumerate(classes):
            for j, b in enumerate(classes):
                cm_rows.append({"mo_hinh": name, "that": a, "du_doan": b, "so_dong": int(cm[i, j]),
                                "ti_le": float(cmn[i, j])})
        # DNS: lỗi có phải do vector giống hệt giao thức khác không?
        dmask = proto[te] == "DNS"
        wrong = pred[dmask] != "DNS"
        tt = trung[te][dmask]
        print(f"DNS sai: {int(wrong.sum())}/{int(dmask.sum())} dòng; trong số dòng sai, "
              f"{(tt[wrong].mean() if wrong.any() else 0):.1%} có vector giống hệt giao thức khác "
              f"(không mô hình nào tách được). Tỉ lệ sai trên dòng DNS 'riêng': "
              f"{(wrong[~tt].mean() if (~tt).any() else 0):.2%}")
    pl.DataFrame(cm_rows).write_csv(args.reports / "buoc5_nham_lan.csv")

    # ================================================================== 4. Chuyển giao từng cặp
    hl.section(f"4. Học trên BENIGN + MỘT giao thức A, kiểm tra Recall trên giao thức B ({gb})")
    print("Đường chéo: B = A, chấm trên test của A. Ngoài đường chéo: chấm trên mọi dòng của B.")
    tg_rows, tg = [], np.zeros((len(refl), len(refl)))
    for i, a in enumerate(refl):
        trm = ((ben | (proto == a)) & (sp == "train"))
        vam = ((ben | (proto == a)) & (sp == "val"))
        _, thr, p = fit_binary(gb, P[gb], args.seed, args.jobs, X, y_att, trm, vam)
        pred = p >= thr
        fpr = recall_of(pred, ben & (sp == "test"))
        for j, b in enumerate(refl):
            msk = (proto == b) & ((sp == "test") if a == b else True)
            tg[i, j] = recall_of(pred, msk)
            tg_rows.append({"hoc_tren": a, "kiem_tra": b, "recall": tg[i, j],
                            "recall_sach": recall_of(pred, msk & ~nghi), "fpr_benign": fpr})
        print(f"  xong {a}", flush=True)
    print(pl.DataFrame({"hoc_tren \\ kiem_tra": refl,
                        **{b: np.round(tg[:, j], 4) for j, b in enumerate(refl)}}))
    print("FPR trên BENIGN test của từng mô hình: " + ", ".join(
        f"{r['hoc_tren']} {r['fpr_benign']:.4f}" for r in tg_rows if r["kiem_tra"] == refl[0]))
    pl.DataFrame(tg_rows).write_csv(args.reports / "buoc5_chuyen_giao.csv")

    # ================================================================== 5. LOPO
    hl.section("5. Leave-one-protocol-out: tấn công phản xạ (gộp) so với BENIGN")
    print("Mô hình đầy đủ: học trên BENIGN + cả 7 giao thức; Recall chấm trên test của từng giao thức.")
    print("LOPO: bỏ hẳn giao thức P khỏi train/val; Recall chấm trên MỌI dòng của P.")
    print("  recall_sach : bỏ dòng nghi_sai_nhan;  recall_rieng: chỉ dòng có vector KHÔNG trùng")
    print("  giao thức khác;  recall_flow: tính theo flow gốc;  ti_le_trung: tỉ lệ dòng của P có vector trùng.")
    lopo, full_models = [], {}
    for name in args.models:
        trm, vam = sp == "train", sp == "val"
        mf, thr_f, pf = fit_binary(name, P[name], args.seed, args.jobs, X, y_att, trm, vam)
        full_models[name] = (mf, thr_f)
        predf = pf >= thr_f
        fpr_f = recall_of(predf, ben & (sp == "test"))
        for pr in refl:
            pm = proto == pr
            keep = ~pm
            _, thr, p = fit_binary(name, P[name], args.seed, args.jobs, X, y_att,
                                   trm & keep, vam & keep)
            pred = p >= thr
            lopo.append({
                "giao_thuc": pr, "mo_hinh": name,
                "recall_day_du": recall_of(predf, pm & (sp == "test")),
                "recall_lopo": recall_of(pred, pm),
                "recall_lopo_sach": recall_of(pred, pm & ~nghi),
                "recall_lopo_rieng": recall_of(pred, pm & ~trung),
                "recall_lopo_flow": recall_flow(pred, pm, w),
                "ti_le_trung": float(trung[pm].mean()),
                "fpr_day_du": fpr_f, "fpr_lopo": recall_of(pred, ben & (sp == "test")),
                "nguong_lopo": thr})
        print(f"  xong {name}", flush=True)
    hl.fmt_table(lopo, list(lopo[0].keys()))
    pl.DataFrame(lopo).write_csv(args.reports / "buoc5_lopo.csv")

    # ================================================================== 6. Ngày 03-11
    hl.section("6. Kiểm tra trên ngày 03-11 (dữ liệu chưa dùng ở bất kỳ bước nào)")
    day2 = None
    files = sorted(args.day2_dir.glob("*.parquet")) if args.day2_dir else []
    if not files:
        print("Bỏ qua (không có --day2-dir hoặc thư mục không có file .parquet).")
    else:
        # Mô hình DNS so với BENIGN của Bước 4 (huấn luyện lại, cùng tham số và cùng cách chia)
        d = pl.read_parquet(args.dns)
        Xd = to_X(d, feats)
        yd = (d["Label"] != "BENIGN").to_numpy().astype(int)
        spd = d[f"split_{SPLIT_KIND}"].to_numpy().astype(str)
        m_dns, r_dns, _ = hl.fit_eval(gb, P[gb], args.seed, args.jobs, Xd, yd, spd)
        thr_dns = r_dns["nguong"]
        m_ref, thr_ref = full_models.get(gb, (None, None))
        del d, Xd
        raw_feats = [c for c in feats if c != "rate_inf"]
        frames = []
        for f in files:
            sch = pl.scan_parquet(f).collect_schema()
            miss = [c for c in raw_feats if c not in sch]
            if miss:
                print(f"  {f.name}: thiếu cột {miss}, điền null")
            lf2 = pl.scan_parquet(f).with_columns([pl.lit(None, dtype=pl.Float64).alias(c) for c in miss])
            lf2 = lf2.with_columns(
                pl.any_horizontal([pl.col(c).is_infinite() | pl.col(c).is_null() for c in RATE_COLS])
                  .alias("rate_inf"),
                *[pl.when(pl.col(c).is_infinite()).then(None).otherwise(pl.col(c)).alias(c)
                  for c in RATE_COLS],
                ((pl.col("Label") != "BENIGN") & (pl.col("Source IP") != ATTACKER_IP)).alias("nghi"),
            ).with_columns(pl.struct(feats).hash(seed=0).alias("h"))
            g = (lf2.group_by("h", "Label")
                    .agg([pl.col(c).first() for c in feats]
                         + [pl.len().alias("so_ban_trung"), pl.col("nghi").all()])
                    .collect(engine="streaming").with_columns(pl.lit(f.stem).alias("file")))
            print(f"  {f.name}: {g['so_ban_trung'].sum():,} flow -> {g.height:,} vector", flush=True)
            frames.append(g)
        day2 = pl.concat(frames, how="vertical_relaxed")
        # BENIGN trùng giữa các file: gộp
        day2 = (day2.group_by("h", "Label")
                    .agg([pl.col(c).first() for c in feats + ["file"]]
                         + [pl.col("so_ban_trung").sum(), pl.col("nghi").all()]))
        X2 = to_X(day2, feats)
        p_dns = m_dns.predict_proba(X2)[:, 1] >= thr_dns
        day2 = day2.with_columns(pl.Series("goi_dns", p_dns))
        if m_ref is not None:
            day2 = day2.with_columns(pl.Series("goi_phan_xa", m_ref.predict_proba(X2)[:, 1] >= thr_ref))
        else:
            day2 = day2.with_columns(pl.lit(None, dtype=pl.Boolean).alias("goi_phan_xa"))
        wf = pl.col("so_ban_trung")
        res = (day2.group_by("Label").agg(
            pl.len().alias("so_vector"), wf.sum().alias("so_flow"),
            pl.col("nghi").sum().alias("nghi_sai_nhan"),
            pl.col("goi_dns").mean().round(4).alias("ti_le_goi_DNS"),
            ((pl.col("goi_dns").cast(pl.Float64) * wf).sum() / wf.sum()).round(4).alias("ti_le_goi_DNS_flow"),
            pl.col("goi_phan_xa").mean().round(4).alias("ti_le_goi_phan_xa"),
            ((pl.col("goi_phan_xa").cast(pl.Float64) * wf).sum() / wf.sum()).round(4)
              .alias("ti_le_goi_phan_xa_flow"))
            .sort("Label"))
        print(f"\nMô hình DNS so với BENIGN: {gb} của Bước 4 (ngưỡng {thr_dns:.4f}).")
        print(f"Mô hình phản xạ so với BENIGN: {gb} đầy đủ của mục 5 (ngưỡng {thr_ref:.4f})."
              if thr_ref is not None else "")
        print("Với BENIGN, các tỉ lệ này là FPR; với tấn công là tỉ lệ bị gọi là DNS / phản xạ.")
        print(res)
        nb = day2.filter(pl.col("Label") == "BENIGN")
        big = nb.filter((pl.col("Protocol") == 17) & (pl.col("Fwd Packet Length Max") >= 1000))
        print(f"\nBENIGN ngày 03-11: {nb.height:,} vector; UDP có gói >= 1.000 byte: {big.height:,} vector "
              f"({int(big['so_ban_trung'].sum()) if big.height else 0:,} flow); bị gọi là DNS: "
              f"{int(big['goi_dns'].sum()) if big.height else 0}; bị gọi là phản xạ: "
              f"{int(big['goi_phan_xa'].sum()) if big.height and m_ref is not None else 0}")
        print("BENIGN theo giao thức:")
        print(nb.group_by("Protocol").agg(pl.len().alias("so_vector"),
                                          pl.col("goi_dns").sum().alias("goi_DNS"),
                                          pl.col("goi_phan_xa").sum().alias("goi_phan_xa"))
                .sort("Protocol"))
        res.write_csv(args.reports / "buoc5_ngay_0311.csv")

    # ================================================================== 7. Hình
    hl.section("7. Vẽ hình")
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    cm, cmn = cm_store[gb]
    fig, ax = plt.subplots(figsize=(8, 6.5))
    ax.imshow(cmn, cmap="Blues", vmin=0, vmax=1)
    for i in range(len(classes)):
        for j in range(len(classes)):
            if cm[i, j]:
                ax.text(j, i, f"{cmn[i, j]:.1%}" if cmn[i, j] >= 0.001 else f"{cm[i, j]}",
                        ha="center", va="center", fontsize=7,
                        color="white" if cmn[i, j] > 0.5 else "black")
    ax.set_xticks(range(len(classes)), classes, rotation=45, ha="right")
    ax.set_yticks(range(len(classes)), classes)
    ax.set_xlabel("Dự đoán"); ax.set_ylabel("Nhãn thật")
    ax.set_title(f"Nhầm lẫn đa lớp trên test ({gb}), tỉ lệ theo hàng")
    fig.tight_layout(); fig.savefig(args.reports / "figures" / "buoc5_nham_lan_da_lop.png", dpi=130)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(7, 6))
    ax.imshow(tg, cmap="RdYlGn", vmin=0, vmax=1)
    for i in range(len(refl)):
        for j in range(len(refl)):
            ax.text(j, i, f"{tg[i, j]:.2f}", ha="center", va="center", fontsize=8)
    ax.set_xticks(range(len(refl)), refl, rotation=45, ha="right")
    ax.set_yticks(range(len(refl)), refl)
    ax.set_xlabel("Kiểm tra trên (Recall)"); ax.set_ylabel("Học trên BENIGN +")
    ax.set_title(f"Chuyển giao giữa các giao thức ({gb})")
    fig.tight_layout(); fig.savefig(args.reports / "figures" / "buoc5_chuyen_giao.png", dpi=130)
    plt.close(fig)

    lp = pl.DataFrame(lopo).filter(pl.col("mo_hinh") == gb)
    fig, ax = plt.subplots(figsize=(9, 4.5))
    xs = np.arange(lp.height)
    for k, (col, lab) in enumerate([("recall_day_du", "Đầy đủ (đã thấy P)"),
                                    ("recall_lopo", "LOPO (chưa thấy P)"),
                                    ("recall_lopo_rieng", "LOPO, chỉ vector riêng")]):
        ax.bar(xs + (k - 1) * 0.27, lp[col].to_numpy(), 0.27, label=lab)
    ax.set_xticks(xs, lp["giao_thuc"].to_list())
    ax.set_ylabel("Recall"); ax.set_ylim(0, 1.05); ax.legend(fontsize=8); ax.grid(axis="y", alpha=0.3)
    ax.set_title(f"Leave-one-protocol-out ({gb})")
    fig.tight_layout(); fig.savefig(args.reports / "figures" / "buoc5_lopo.png", dpi=130)
    plt.close(fig)

    hl.section("Hoàn tất")
    print(f"Tổng thời gian: {(time.time() - t0) / 60:.1f} phút")
    for p in ["buoc5_ablation.csv", "buoc5_nham_lan.csv", "buoc5_chuyen_giao.csv", "buoc5_lopo.csv"] + \
             (["buoc5_ngay_0311.csv"] if day2 is not None else []) + \
             ["figures/buoc5_nham_lan_da_lop.png", "figures/buoc5_chuyen_giao.png", "figures/buoc5_lopo.png"]:
        print(f"- {args.reports / p}")


if __name__ == "__main__":
    main()