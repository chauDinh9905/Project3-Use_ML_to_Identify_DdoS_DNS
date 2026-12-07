import polars as pl

for f, n in [("buoc5_ablation.csv", 16), ("buoc5_chuyen_giao.csv", 49),
             ("buoc5_lopo.csv", 14), ("buoc5_nham_lan.csv", 64)]:
    print(f, pl.read_csv(f"reports/{f}").height, "dòng (phải bằng", n, ")")

lopo = pl.read_csv("reports/buoc5_lopo.csv")
print(lopo.filter(pl.col("giao_thuc") == "DNS").select(
    "mo_hinh", "recall_day_du", "recall_lopo", "recall_lopo_rieng", "ti_le_trung", "fpr_lopo"))

cg = pl.read_csv("reports/buoc5_chuyen_giao.csv")
print(cg.filter(pl.col("kiem_tra") == "DNS").sort("recall", descending=True)
        .select("hoc_tren", "recall", "recall_sach", "fpr_benign"))