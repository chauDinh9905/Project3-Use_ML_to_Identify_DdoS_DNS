import json
import polars as pl

r = pl.read_csv("reports/buoc4_ket_qua.csv")
p = pl.read_parquet("reports/buoc4_du_doan_test.parquet")

print(r.group_by("thi_nghiem").len().sort("thi_nghiem"))
print("Số dòng dự đoán:", p.height, "(phải bằng 12.045 × 6 mô hình × 2 cách chia = 144.540)")
print(json.load(open("reports/buoc4_tham_so.json", encoding="utf-8"))["mo_hinh_chon_theo_val"])

# Recall tính theo flow gốc: mỗi vector được nhân với số lần nó xuất hiện trong dữ liệu gốc
print(p.filter(pl.col("Label") != "BENIGN").group_by("split", "mo_hinh").agg(
    pl.col("du_doan").mean().round(5).alias("recall_theo_vector"),
    ((pl.col("du_doan") * pl.col("so_ban_trung")).sum() / pl.col("so_ban_trung").sum())
        .round(5).alias("recall_theo_flow_goc"),
).sort("split", "mo_hinh"))