import polars as pl

for f, n in [("buoc6_nhieu_nhan.csv", 4), ("buoc6_bao_nham_0311.csv", 5),
             ("buoc6_nham_lan_dns.csv", 9), ("buoc6_loi_buoc4.csv", 37)]:
    print(f, pl.read_csv(f"reports/{f}").height, "dòng (phải bằng", n, ")")

print(pl.read_csv("reports/buoc6_nhieu_nhan.csv").select(
    "mo_hinh", "bien_the", "fpr_0311", "fpr_0311_tcp", "fpr_0311_udp", "f1_sach"))