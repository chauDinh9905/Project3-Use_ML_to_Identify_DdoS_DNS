"""
Bước 6 - Phân tích lỗi.

Đầu vào : data/processed/clean_all.parquet, data/processed/dns_binary.parquet   (Bước 3)
          reports/features.json, reports/buoc4_tham_so.json, reports/buoc4_du_doan_test.parquet (Bước 4)
          data/parquet_0311/*.parquet                                           (Bước 5)
Đầu ra  : reports/buoc6_nhieu_nhan.csv        - có/không có dòng nghi sai nhãn: kết quả 01-12 và 03-11
          reports/buoc6_bao_nham_0311.csv     - đặc điểm các flow BENIGN ngày 03-11 bị báo nhầm
          reports/buoc6_nham_lan_dns.csv      - đặc trưng của DNS bị nhầm với giao thức khác
          reports/buoc6_loi_buoc4.csv         - các dòng mô hình Bước 4 đoán sai trên test
          reports/figures/buoc6_nhieu_nhan.png
          data/processed/ngay_0311_vector.parquet  - ngày 03-11 đã khử trùng (lưu đệm, lần sau đọc lại)

Dùng lại các hàm của src/huan_luyen.py và src/tong_quat_hoa.py (cùng thư mục).

Chạy: python src/phan_tich_loi.py --day2-dir data/parquet_0311 --jobs 2 \
          | tee reports/buoc6_phan_tich_loi.txt
"""
import argparse
import json
import time
import warnings
from pathlib import Path

import numpy as np
import polars as pl

import huan_luyen as hl
import tong_quat_hoa as tq

warnings.filterwarnings("ignore", category=UserWarning)
KEY = ["Protocol", "Total Fwd Packets", "Total Backward Packets", "Fwd Packet Length Max",
       "Fwd Packet Length Min", "Packet Length Std", "Flow Duration", "Flow IAT Mean",
       "Flow Bytes/s", "Inbound", "Init_Win_bytes_forward"]
SHORT = {"Protocol": "proto", "Total Fwd Packets": "goi_di", "Total Backward Packets": "goi_ve",
         "Fwd Packet Length Max": "kt_max", "Fwd Packet Length Min": "kt_min",
         "Packet Length Std": "kt_std", "Flow Duration": "thoi_luong", "Flow IAT Mean": "iat_tb",
         "Flow Bytes/s": "byte_s", "Inbound": "inbound", "Init_Win_bytes_forward": "init_win"}
CONFUSED = ["MSSQL", "LDAP", "SNMP", "NetBIOS"]      # nhầm nhiều nhất với DNS ở Bước 5


def load_day2(d2dir, feats, cache):
    """Ngày 03-11: khử trùng theo (vector đặc trưng, nhãn); giữ cổng của lần xuất hiện đầu để tham khảo."""
    if cache.exists():
        print(f"Đọc lại bản lưu đệm {cache}")
        return pl.read_parquet(cache)
    raw_feats = [c for c in feats if c != "rate_inf"]
    frames = []
    for f in sorted(d2dir.glob("*.parquet")):
        sch = pl.scan_parquet(f).collect_schema()
        miss = [c for c in raw_feats if c not in sch]
        lf = pl.scan_parquet(f).with_columns([pl.lit(None, dtype=pl.Float64).alias(c) for c in miss])
        lf = lf.with_columns(
            pl.any_horizontal([pl.col(c).is_infinite() | pl.col(c).is_null() for c in tq.RATE_COLS])
              .alias("rate_inf"),
            *[pl.when(pl.col(c).is_infinite()).then(None).otherwise(pl.col(c)).alias(c)
              for c in tq.RATE_COLS],
            ((pl.col("Label") != "BENIGN") & (pl.col("Source IP") != tq.ATTACKER_IP)).alias("nghi"),
        ).with_columns(pl.struct(feats).hash(seed=0).alias("h"))
        ports = [c for c in ["Source Port", "Destination Port"] if c in sch]
        g = (lf.group_by("h", "Label")
               .agg([pl.col(c).first() for c in feats + ports]
                    + [pl.len().alias("so_ban_trung"), pl.col("nghi").all()])
               .collect(engine="streaming"))
        print(f"  {f.name}: {g['so_ban_trung'].sum():,} flow -> {g.height:,} vector", flush=True)
        frames.append(g)
    day2 = pl.concat(frames, how="diagonal_relaxed")
    other = [c for c in day2.columns if c not in ("h", "Label", "so_ban_trung", "nghi")]
    day2 = day2.group_by("h", "Label").agg([pl.col(c).first() for c in other]
                                          + [pl.col("so_ban_trung").sum(), pl.col("nghi").all()])
    cache.parent.mkdir(parents=True, exist_ok=True)
    day2.write_parquet(cache, compression="zstd")
    return day2


def load_refl(clean, dns, feats, cap, seed):
    """Giống Bước 5: BENIGN + 7 giao thức phản xạ; BENIGN và DNS giữ cách chia của Bước 3."""
    need = ["h", "Label", "nghi_sai_nhan", "so_ban_trung"] + feats
    lf = pl.scan_parquet(clean).select(need).with_columns(
        pl.col("Label").map_elements(tq.proto_of, return_dtype=pl.String).alias("proto"))
    found = set(lf.select("proto").unique().collect()["proto"].to_list())
    refl = [p for p in tq.REFL if p in found]
    hp = lf.filter(pl.col("proto").is_in(refl)).select("h", "proto").collect()
    multi_h = hp.group_by("h").agg(pl.col("proto").n_unique().alias("k")).filter(pl.col("k") > 1)["h"]
    del hp
    split = pl.read_parquet(dns, columns=["h", "Label", "split_ngau_nhien"]).rename(
        {"split_ngau_nhien": "split"})
    parts = []
    for pr in ["BENIGN"] + refl:
        df = lf.filter(pl.col("proto") == pr).collect()
        if pr not in ("BENIGN", "DNS") and df.height > cap:
            df = df.sort("h").sample(cap, seed=seed)
        if pr in ("BENIGN", "DNS"):
            df = df.join(split, on=["h", "Label"], how="left")
        else:
            df = df.sort("h").with_columns(pl.Series(
                "split", hl.stratified_split(np.full(df.height, pr), seed).astype(str)))
        parts.append(df)
    data = pl.concat(parts, how="vertical_relaxed").with_columns(
        pl.col("h").is_in(multi_h.implode()).alias("trung_giao_thuc_khac"))
    return data, refl


def med_table(groups, cols):
    """groups: list (tên nhóm, DataFrame). Trung vị các đặc trưng chính của mỗi nhóm."""
    rows = []
    for name, df in groups:
        r = {"nhom": name, "so_vector": df.height}
        for c in cols:
            r[c] = float(df[c].median()) if df.height and df[c].null_count() < df.height else None
        rows.append(r)
    t = pl.DataFrame(rows)
    return t.with_columns([pl.col(c).round(1) for c in cols]).rename({c: SHORT.get(c, c) for c in cols})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--clean", type=Path, default=Path("data/processed/clean_all.parquet"))
    ap.add_argument("--dns", type=Path, default=Path("data/processed/dns_binary.parquet"))
    ap.add_argument("--features", type=Path, default=Path("reports/features.json"))
    ap.add_argument("--params", type=Path, default=Path("reports/buoc4_tham_so.json"))
    ap.add_argument("--preds", type=Path, default=Path("reports/buoc4_du_doan_test.parquet"))
    ap.add_argument("--day2-dir", type=Path, default=Path("data/parquet_0311"))
    ap.add_argument("--day2-cache", type=Path, default=Path("data/processed/ngay_0311_vector.parquet"))
    ap.add_argument("--reports", type=Path, default=Path("reports"))
    ap.add_argument("--cap", type=int, default=40_000)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--jobs", type=int, default=2)
    args = ap.parse_args()
    (args.reports / "figures").mkdir(parents=True, exist_ok=True)
    pl.Config.set_tbl_rows(60)
    pl.Config.set_tbl_cols(-1)
    pl.Config.set_tbl_width_chars(250)
    pl.Config.set_tbl_hide_dataframe_shape(True)
    pl.Config.set_tbl_hide_column_data_types(True)
    t0 = time.time()
    feats = json.load(open(args.features, encoding="utf-8"))["features"]
    hl.FEATS[:] = feats
    gb = hl.GB_NAME
    prm = tq.load_params(args.params, gb)
    key = [c for c in KEY if c in feats]

    # ================================================================== 1. Dữ liệu
    hl.section("1. Dữ liệu")
    print("Tên viết tắt trong các bảng: " + ", ".join(f"{v} = {k}" for k, v in SHORT.items() if k in key))
    d = pl.read_parquet(args.dns)
    Xd = tq.to_X(d, feats)
    yd = (d["Label"] != "BENIGN").to_numpy().astype(int)
    spd = d["split_ngau_nhien"].to_numpy().astype(str)
    nd = d["nghi_sai_nhan"].to_numpy().astype(bool)
    print(f"DNS + BENIGN (01-12): {d.height:,} vector; dòng nghi sai nhãn: {int(nd.sum()):,}")
    print(d.filter(pl.col("nghi_sai_nhan")).group_by("Protocol").len().sort("Protocol")
           .rename({"len": "so_vector_nghi_sai_nhan"}))
    r, refl = load_refl(args.clean, args.dns, feats, args.cap, args.seed)
    Xr = tq.to_X(r, feats)
    pr = r["proto"].to_numpy()
    yr = (pr != "BENIGN").astype(int)
    spr = r["split"].to_numpy()
    nr = r["nghi_sai_nhan"].to_numpy().astype(bool)
    print(f"Tập phản xạ (01-12): {r.height:,} vector, giao thức {refl}")
    day2 = None
    if args.day2_cache.exists() or any(args.day2_dir.glob("*.parquet")):
        day2 = load_day2(args.day2_dir, feats, args.day2_cache)
        X2 = tq.to_X(day2, feats)
        lab2 = day2["Label"].to_numpy()
        prot2 = day2["Protocol"].to_numpy()
        ben2 = lab2 == "BENIGN"
        print(f"Ngày 03-11: {day2.height:,} vector ({int(ben2.sum()):,} BENIGN)")
    else:
        print("Không có dữ liệu ngày 03-11: bỏ qua các phần dùng ngày 03-11")

    # ================================================================== 2. Nhiễu nhãn
    hl.section("2. Có và không có dòng nghi sai nhãn khi huấn luyện (kiểm chứng giả thuyết báo nhầm TCP)")
    print("bo_nghi: bỏ dòng nghi_sai_nhan khỏi train và val; test 01-12 giữ nguyên.")
    print("Cột *_sach: chấm trên test 01-12 đã bỏ dòng nghi sai nhãn.")
    rows, keep_models = [], {}
    setups = [("DNS", Xd, yd, spd, nd, d["Label"].to_numpy() != "BENIGN"),
              ("phan_xa", Xr, yr, spr, nr, pr != "BENIGN")]
    for loai, X, y, sp, ng, att in setups:
        for bt in ["day_du", "bo_nghi"]:
            keep = np.ones(len(y), bool) if bt == "day_du" else ~ng
            m, thr, p = tq.fit_binary(gb, prm, args.seed, args.jobs, X, y,
                                      (sp == "train") & keep, (sp == "val") & keep)
            keep_models[(loai, bt)] = (m, thr)
            te = sp == "test"
            a = hl.metrics(y[te], p[te], thr, "t")
            b = hl.metrics(y[te & ~ng], p[te & ~ng], thr, "s")
            row = {"mo_hinh": loai, "bien_the": bt, "nguong": thr,
                   "f1_0112": a["t_f1"], "recall_0112": a["t_recall"], "fpr_0112": a["t_fpr"],
                   "f1_sach": b["s_f1"], "recall_sach": b["s_recall"], "fpr_sach": b["s_fpr"]}
            if day2 is not None:
                pred2 = m.predict_proba(X2)[:, 1] >= thr
                row["fpr_0311"] = float(pred2[ben2].mean())
                row["fpr_0311_tcp"] = float(pred2[ben2 & (prot2 == 6)].mean())
                row["fpr_0311_udp"] = float(pred2[ben2 & (prot2 == 17)].mean())
                for lab in sorted(set(lab2) - {"BENIGN"}):
                    row[f"bat_{lab}"] = float(pred2[lab2 == lab].mean())
                keep_models[(loai, bt)] = (m, thr, pred2)
            rows.append(row)
        print(f"  xong {loai}", flush=True)
    nh = pl.DataFrame(rows)
    cols1 = ["mo_hinh", "bien_the", "f1_0112", "recall_0112", "fpr_0112", "f1_sach", "recall_sach", "fpr_sach"]
    print("\nKết quả trên test ngày 01-12:")
    print(nh.select(cols1).with_columns([pl.col(c).round(4) for c in cols1[2:]]))
    if day2 is not None:
        cols2 = ["mo_hinh", "bien_the", "fpr_0311", "fpr_0311_tcp", "fpr_0311_udp"] + \
                [c for c in nh.columns if c.startswith("bat_")]
        print("\nKết quả trên ngày 03-11 (fpr_*: BENIGN bị báo tấn công; bat_*: tỉ lệ vector tấn công bị bắt):")
        print(nh.select(cols2).with_columns([pl.col(c).round(4) for c in cols2[2:]]))
    nh.write_csv(args.reports / "buoc6_nhieu_nhan.csv")

    # ================================================================== 3. Báo nhầm ngày 03-11
    hl.section("3. Các flow BENIGN ngày 03-11 bị báo nhầm (mô hình DNS)")
    if day2 is None:
        print("Bỏ qua (không có dữ liệu ngày 03-11).")
    else:
        b2 = day2.filter(pl.col("Label") == "BENIGN").with_columns(
            pl.Series("fp_day_du", keep_models[("DNS", "day_du")][2][ben2]),
            pl.Series("fp_bo_nghi", keep_models[("DNS", "bo_nghi")][2][ben2]))
        print(f"Báo nhầm: đầy đủ {int(b2['fp_day_du'].sum()):,} vector, bỏ nghi {int(b2['fp_bo_nghi'].sum()):,} vector; "
              f"chung cả hai: {int((b2['fp_day_du'] & b2['fp_bo_nghi']).sum()):,}")
        print("\nTheo giao thức (6 = TCP, 17 = UDP):")
        print(b2.group_by("Protocol").agg(pl.len().alias("so_vector"),
                                          pl.col("fp_day_du").sum().alias("fp_day_du"),
                                          pl.col("fp_bo_nghi").sum().alias("fp_bo_nghi")).sort("Protocol"))
        if "Destination Port" in b2.columns:
            print("\nTop 10 cổng đích của BENIGN bị báo nhầm (mô hình đầy đủ), so với toàn bộ BENIGN:")
            tot = b2.group_by("Destination Port").len().rename({"len": "tong"})
            fp = (b2.filter(pl.col("fp_day_du")).group_by("Destination Port").len()
                    .rename({"len": "bao_nham"}).join(tot, on="Destination Port")
                    .with_columns((pl.col("bao_nham") / pl.col("tong")).round(3).alias("ti_le_bao_nham"))
                    .sort("bao_nham", descending=True).head(10))
            print(fp)
        dns_tcp = d.filter((pl.col("Label") != "BENIGN") & (pl.col("Protocol") != 17))
        ben_tcp = d.filter((pl.col("Label") == "BENIGN") & (pl.col("Protocol") == 6))
        groups = [("BENIGN 03-11 TCP bị báo nhầm", b2.filter(pl.col("fp_day_du") & (pl.col("Protocol") == 6))),
                  ("BENIGN 03-11 TCP đúng", b2.filter(~pl.col("fp_day_du") & (pl.col("Protocol") == 6))),
                  ("Nhãn DNS nhưng không phải UDP (01-12)", dns_tcp),
                  ("BENIGN 01-12 TCP", ben_tcp),
                  ("BENIGN 03-11 UDP bị báo nhầm", b2.filter(pl.col("fp_day_du") & (pl.col("Protocol") == 17)))]
        t = med_table(groups, key)
        print("\nTrung vị các đặc trưng chính theo nhóm:")
        print(t)
        t.write_csv(args.reports / "buoc6_bao_nham_0311.csv")

    # ================================================================== 4. Nhầm lẫn DNS với giao thức khác
    hl.section("4. DNS bị nhầm với giao thức nào, và khác nhau ở đặc trưng gì (đa lớp, test)")
    tr, te = spr == "train", spr == "test"
    mc = hl.make_model(gb, prm, args.seed, args.jobs)
    mc.fit(Xr[tr], pr[tr])
    pred = mc.predict(Xr[te])
    rt = r.filter(pl.Series(te)).with_columns(pl.Series("du_doan", pred))
    print(f"Recall DNS (đa lớp): {(rt.filter(pl.col('proto') == 'DNS')['du_doan'] == 'DNS').mean():.4f}")
    groups = [("DNS đoán đúng", rt.filter((pl.col("proto") == "DNS") & (pl.col("du_doan") == "DNS")))]
    for c in CONFUSED:
        if c in refl:
            groups.append((f"DNS bị đoán là {c}",
                           rt.filter((pl.col("proto") == "DNS") & (pl.col("du_doan") == c))))
            groups.append((f"{c} thật", rt.filter(pl.col("proto") == c)))
    t = med_table(groups, key)
    share = [float(g["trung_giao_thuc_khac"].mean()) if g.height else None for _, g in groups]
    t = t.with_columns(pl.Series("ti_le_vector_trung", share).round(3))
    print("\nTrung vị các đặc trưng chính; ti_le_vector_trung = tỉ lệ vector giống hệt giao thức khác:")
    print(t)
    t.write_csv(args.reports / "buoc6_nham_lan_dns.csv")

    # ================================================================== 5. Lỗi của mô hình Bước 4
    hl.section(f"5. Các dòng {gb} của Bước 4 đoán sai trên test 01-12")
    if not args.preds.exists():
        print(f"Bỏ qua (không thấy {args.preds}).")
    else:
        pr4 = pl.read_parquet(args.preds).filter(
            (pl.col("mo_hinh") == gb) & (pl.col("du_doan") != (pl.col("Label") != "BENIGN").cast(pl.Int64)))
        info = d.select(["h", "Label", "Source IP"] + [c for c in key if c != "Protocol"] + ["Protocol"])
        err = pr4.join(info, on=["h", "Label"], how="left").with_columns(
            pl.when(pl.col("Label") == "BENIGN").then(pl.lit("FP")).otherwise(pl.lit("FN")).alias("loai_loi"))
        print(err.group_by("split", "loai_loi", "nghi_sai_nhan", "Protocol").len()
                 .sort("split", "loai_loi", "nghi_sai_nhan", "Protocol"))
        show = ["split", "loai_loi", "source_file", "nghi_sai_nhan", "Source IP", "xac_suat"] + key
        print("\nChi tiết (tối đa 40 dòng):")
        print(err.sort("split", "loai_loi").select([c for c in show if c in err.columns]).head(40)
                 .with_columns(pl.col("xac_suat").round(4), *[pl.col(c).round(1) for c in key])
                 .rename({c: SHORT.get(c, c) for c in key}))
        err.select([c for c in show if c in err.columns]).write_csv(args.reports / "buoc6_loi_buoc4.csv")

    # ================================================================== 6. Hình
    hl.section("6. Vẽ hình")
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    metrics_plot = [("fpr_0112", "FPR 01-12")] + ([("fpr_0311_tcp", "FPR 03-11, TCP"),
                                                   ("fpr_0311_udp", "FPR 03-11, UDP")] if day2 is not None else [])
    fig, ax = plt.subplots(figsize=(8, 4.5))
    labels = [f"{a}\n{b}" for a, b in zip(nh["mo_hinh"], nh["bien_the"])]
    xs = np.arange(nh.height)
    wdt = 0.8 / len(metrics_plot)
    for k, (c, lab) in enumerate(metrics_plot):
        v = nh[c].to_numpy() * 100
        bars = ax.bar(xs + (k - (len(metrics_plot) - 1) / 2) * wdt, v, wdt, label=lab)
        ax.bar_label(bars, fmt="%.2f", fontsize=7)
    ax.set_xticks(xs, labels)
    ax.set_ylabel("Tỉ lệ báo nhầm BENIGN (%)")
    ax.set_title("Ảnh hưởng của dòng nghi sai nhãn đến báo nhầm")
    ax.legend(fontsize=8); ax.grid(axis="y", alpha=0.3)
    fig.tight_layout(); fig.savefig(args.reports / "figures" / "buoc6_nhieu_nhan.png", dpi=130)
    plt.close(fig)

    hl.section("Hoàn tất")
    print(f"Tổng thời gian: {(time.time() - t0) / 60:.1f} phút")


if __name__ == "__main__":
    main()