# Ghi chú Bước 5: Thí nghiệm tổng quát hóa (RQ3)

Nguồn số liệu: `reports/buoc5_tong_quat_hoa.txt` (chạy đầy đủ, có ngày 03-11; tổng thời gian 4,3 phút), kết quả kiểm tra nhanh ở mục 5.5 và 3 hình `buoc5_*.png`. Mô hình: LightGBM và Logistic Regression, tham số lấy từ Bước 4, một seed (42). Hoàn thành ngày 07/12/2026, sớm một tuần so với kế hoạch (tuần 10: 14–20/12).

Kiểm tra tính toàn vẹn: số vector BENIGN (24.737) và DNS (35.485) khớp Bước 3; tỉ lệ dòng DNS có vector trùng giao thức khác là 22,8%, khớp con số 23% của Bước 3; các file kết quả có đúng số dòng.

---

## 1. Dữ liệu: các giao thức chia sẻ vector với nhau đến đâu

Tỉ lệ vector của giao thức ở hàng cũng xuất hiện **giống hệt** ở giao thức ở cột (toàn bộ dữ liệu 01-12):

| | DNS | LDAP | MSSQL | NetBIOS | NTP | SNMP | SSDP |
|---|---|---|---|---|---|---|---|
| **DNS** | | 5,1% | 11,0% | 5,7% | 0,6% | 8,9% | 6,4% |
| **LDAP** | **35,8%** | | 10,4% | 1,5% | 0,4% | 24,3% | 5,4% |
| **MSSQL** | 23,8% | 3,2% | | 15,5% | 0,7% | 4,9% | 7,9% |
| **NetBIOS** | 22,1% | 0,8% | 27,7% | | 0,8% | 5,8% | 8,0% |
| **NTP** | 0,02% | 0% | 0,01% | 0,01% | | 0,01% | 0,01% |
| **SNMP** | 21,6% | 8,3% | 5,5% | 3,7% | 0,8% | | 9,5% |
| **SSDP** | 0,3% | 0,04% | 0,2% | 0,1% | 0,01% | 0,2% | |

- Năm giao thức **DNS, LDAP, MSSQL, NetBIOS, SNMP tạo thành một cụm**: 22–36% vector của mỗi giao thức trong cụm xuất hiện giống hệt ở DNS. Với những vector này, không mô hình nào biết được flow thuộc giao thức nào.
- **NTP và SSDP tách biệt** (dưới 0,4% vector trùng). Hai giao thức này cũng có rất nhiều vector khác nhau (khoảng 1,1 triệu và 658 nghìn), trong khi LDAP chỉ có 5.012 vector cho 2,2 triệu flow.
- Bảng không đối xứng: 35,8% vector LDAP có ở DNS, nhưng chúng chỉ chiếm 5,1% vector DNS. LDAP chỉ phủ một vùng nhỏ trong không gian của DNS (giải thích kết quả chuyển giao ở mục 4).

**Kết luận về URG Flag Count** (việc còn lại từ Bước 4):

- Với **mọi** nhãn, URG Flag Count khác 0 **chỉ** ở flow TCP (Protocol = 6), và luôn bằng 0 ở flow UDP.
- Trong các flow TCP, 36–69% có URG khác 0. Cờ URG hầu như không được dùng trong lưu lượng thật, nên tỉ lệ này gần như chắc chắn là **lỗi đếm của CICFlowMeter**.
- Vì vậy URG Flag Count **không phải dấu hiệu tấn công**, mà chỉ là một cách khác để mã hóa "TCP hay UDP". Nó đứng top 3 tầm quan trọng ở Bước 4 vì cùng vai trò với Protocol và Init_Win_bytes.
- Bảng này còn cho thấy 1.150 vector DNS là TCP và 195 vector có Protocol = 0 (không hợp lệ), tổng 1.345 vector (3,8% số vector DNS). Một flow phản xạ DNS qua UDP không thể là TCP: các dòng này nằm trong nhóm `nghi_sai_nhan`, củng cố giả thuyết gán nhãn sai ở Bước 4.

## 2. Ablation kết hợp (DNS so với BENIGN, LightGBM)

| Biến thể | Số cột | F1 ngẫu nhiên | F1 thời gian | F1 test sạch (ngẫu nhiên / thời gian) | FPR ngẫu nhiên / thời gian |
|---|---|---|---|---|---|
| Đầy đủ | 47 | 0,9994 | 0,9980 | 0,9994 / 0,9990 | 0,16% / 0,24% |
| Bỏ "đường tắt" + URG (Inbound, Init_Win_bytes ×2, Protocol, URG) | 42 | 0,9952 | 0,9910 | 0,9981 / 0,9979 | 0,46% / 0,28% |
| Bỏ thêm 8 cột kích thước gói | 34 | 0,9943 | 0,9899 | 0,9979 / 0,9970 | 0,44% / 0,53% |
| Chỉ giữ 13 cột thời gian | 13 | 0,9695 | 0,9593 | 0,9735 / 0,9654 | 5,9% / 6,3% |

(Random Forest cho kết quả gần như giống hệt.)

- **Mất cả dấu hiệu "UDP một chiều đi vào" lẫn kích thước gói, mô hình vẫn đạt F1 0,99, và 0,997–0,998 trên test sạch.** Thông tin phân biệt có mặt ở rất nhiều nhóm đặc trưng.
- **Phần lớn lỗi tăng thêm khi bỏ các cột "đường tắt" rơi vào dòng nghi sai nhãn.** Ví dụ chia theo thời gian, bỏ "đường tắt" làm FN tăng từ 16 lên 113, nhưng Recall trên dòng sạch vẫn 0,9979: khoảng 99 trong 113 FN là dòng nghi sai nhãn. Nói cách khác, Protocol, Init_Win_bytes và URG chủ yếu giúp mô hình "học thuộc" các dòng TCP bị gán nhãn DNS, chứ không giúp phát hiện tấn công thật.
- **Chỉ với thời gian giữa các gói**, mô hình vẫn đạt F1 0,96–0,97, ngang luật một ngưỡng trên kích thước gói (0,93–0,96), nhưng FPR tăng lên khoảng 6%.
- Lưu ý: biến thể 34 cột vẫn giữ Flow Bytes/s, mà tốc độ byte phụ thuộc vào kích thước gói, nên thông tin kích thước chưa bị loại hoàn toàn. Biến thể "chỉ thời gian" là phép thử sạch.

## 3. DNS bị nhầm với giao thức nào (phân loại 8 lớp, LightGBM)

Macro F1 = 0,79. Recall theo từng lớp (đường chéo):

| BENIGN | DNS | LDAP | MSSQL | NetBIOS | NTP | SNMP | SSDP |
|---|---|---|---|---|---|---|---|
| 99,4% | **59,1%** | 80,5% | 77,7% | 79,8% | 97,9% | 78,0% | 99,0% |

Hàng DNS: đoán đúng 59,1%; nhầm thành **MSSQL 11,6%, LDAP 10,4%, SNMP 9,6%, NetBIOS 6,8%**, NTP 1,7%, BENIGN 0,6%, SSDP 0,2%.

- DNS là lớp **khó nhận diện nhất**, dù có nhiều dữ liệu huấn luyện nhất (21.291 vector). Nó bị nhầm đúng với 4 giao thức cùng cụm ở mục 1. NTP và SSDP, hai giao thức tách biệt, được nhận diện gần như hoàn hảo.
- Trong 2.904 dòng DNS bị đoán sai, **50,3% có vector giống hệt giao thức khác**: một nửa số lỗi là không thể tránh. Nhưng ngay cả trên dòng DNS "riêng" (vector không trùng), tỉ lệ sai vẫn là **26,4%**. Thống kê mức flow của DNS trong testbed này rất giống các giao thức cùng cụm.
- Các cặp nhầm lẫn khác cũng đi theo cụm: LDAP ↔ SNMP (12,6% và 12,0%), MSSQL ↔ NetBIOS (11,3% và 11,5%).
- 0,6% dòng DNS bị đoán là BENIGN, khớp với nhóm dòng nghi sai nhãn.

## 4. Chuyển giao: học trên một giao thức, kiểm tra trên giao thức khác (LightGBM)

Recall trên DNS của mô hình chỉ học BENIGN + một giao thức A (cột DNS của ma trận):

| Học trên | SNMP | NetBIOS | NTP | MSSQL | SSDP | LDAP |
|---|---|---|---|---|---|---|
| Recall trên DNS | 99,3% | 96,5% | 91,0% | 90,4% | 90,2% | **71,9%** |
| Số vector train của A | 8.752 | 5.499 | 24.000 | 9.820 | 24.000 | 3.007 |

- **DNS là "người thầy" tốt nhất:** mô hình chỉ học DNS bắt được 99,75–100% mọi giao thức khác (hàng DNS của ma trận). Một phần do DNS có nhiều dữ liệu và đa dạng, nhưng không chỉ vậy: NTP và SSDP có nhiều dữ liệu hơn (24.000 vector) mà chỉ dạy được 90–91% DNS.
- **Độ đa dạng quan trọng hơn số lượng.** SNMP (8.752 vector, cùng cụm với DNS) dạy được 99,3%; NTP, SSDP (cụm riêng) chỉ 90–91%.
- **LDAP dạy kém nhất** (71,9% trên DNS; chỉ 4% trên SSDP và 37% trên NetBIOS): ít dữ liệu nhất và chỉ phủ một vùng hẹp (mục 1).
- Ma trận không đối xứng: DNS dạy LDAP được 99,96%, nhưng LDAP dạy DNS chỉ 71,9%.
- FPR trên BENIGN của mọi mô hình đều ≤ 0,16%.

## 5. Leave-one-protocol-out: phát hiện giao thức chưa từng thấy

Bài toán: tấn công phản xạ (gộp 7 giao thức) so với BENIGN. LightGBM:

| Giao thức bỏ ra (P) | Recall đầy đủ (đã thấy P) | Recall LOPO (chưa thấy P) | LOPO, vector riêng | LOPO, test sạch | LOPO, theo flow | Tỉ lệ vector trùng |
|---|---|---|---|---|---|---|
| **DNS** | 99,94% | **99,40%** | **99,24%** | 99,70% | 99,99% | 22,8% |
| LDAP | 100% | 99,98% | 99,97% | 100% | 100% | 41,9% |
| MSSQL | 100% | 100% | 100% | 100% | 100% | 31,8% |
| NetBIOS | 99,89% | 99,96% | 99,93% | 99,98% | 100% | 33,3% |
| NTP | 100% | 100% | 99,99% | 100% | 100% | 0,03% |
| SNMP | 100% | 99,97% | 99,96% | 99,98% | 100% | 29,5% |
| SSDP | 100% | 100% | 100% | 100% | 100% | 0,5% |

FPR của LightGBM: 0,22% (đầy đủ), 0,06–0,26% (LOPO). Logistic Regression thấp hơn (Recall LOPO 0,97–0,999) và FPR cao hơn nhiều (0,7–1,4%).

- **Mô hình chưa bao giờ thấy tấn công DNS vẫn bắt được 99,4% vector DNS, và 99,24% vector không trùng giao thức nào.** Kết quả này không nhờ các vector trùng.
- DNS là giao thức **khó tổng quát hóa nhất** trong 7 giao thức, nhưng chỉ kém mô hình đã thấy DNS khoảng 0,5 điểm. Tính theo flow gốc, Recall vẫn 99,99%: các vector bị bỏ sót là kiểu hiếm.
- Kết hợp với mục 3: mô hình **phát hiện** được DNS là tấn công phản xạ rất tốt, nhưng **không định danh** được đó là DNS.

## 6. Ngày 03-11 (dữ liệu chưa dùng ở bất kỳ bước nào)

Hai mô hình: (a) LightGBM DNS so với BENIGN của Bước 4; (b) LightGBM phản xạ so với BENIGN (đầy đủ, mục 5).

| Nhãn ngày 03-11 | Số vector | Số flow | Gọi là DNS (vector / flow) | Gọi là phản xạ (vector / flow) |
|---|---|---|---|---|
| **BENIGN** | 45.307 | 56.965 | **1,87% / 2,00%** | **1,50% / 1,58%** |
| LDAP | 3.109 | 1.915.122 | 99,0% / 100% | 99,0% / 100% |
| MSSQL | 24.528 | 5.787.453 | 99,9% / 100% | 99,9% / 100% |
| NetBIOS | 7.051 | 3.657.497 | 99,5% / 100% | 99,9% / 100% |
| **Portmap** (giao thức mới) | 1.104 | 186.960 | 95,6% / 99,97% | **97,2% / 99,98%** |
| Syn (TCP) | 525.718 | 4.891.500 | 40,8% / 36,9% | 55,4% / 38,6% |
| UDP flood | 1.001.687 | 3.867.155 | 100% / 100% | 100% / 100% |
| UDPLag | 350 | 1.873 | 95,7% / 99,2% | 96,9% / 99,4% |

**Tấn công:**

- Cùng giao thức, khác ngày (LDAP, MSSQL, NetBIOS): mô hình phản xạ bắt được 99–99,9% vector và 100% flow. **Tổng quát hóa sang ngày khác tốt.**
- **Portmap**, giao thức phản xạ không có trong ngày 01-12, trên một ngày khác: 97,2% vector, 99,98% flow. Đây là phép LOPO "thật" và xác nhận kết quả mục 5.
- Mô hình "DNS" gọi **100% UDP flood** và 99%+ LDAP, MSSQL, NetBIOS là DNS. Nó thực chất là bộ phát hiện **"tấn công lưu lượng lớn qua UDP đi vào nạn nhân"**, không phải bộ phát hiện DNS.

**BENIGN:**

- **FPR tăng khoảng 12 lần so với ngày 01-12** (1,87% so với 0,16% của mô hình DNS).
- Báo nhầm tập trung ở **TCP**: 800/29.693 flow TCP (2,7%) so với 46/14.833 flow UDP (0,31%).
- Giả thuyết: tập huấn luyện có 1.345 vector "DNS" là TCP hoặc Protocol 0 (dòng nghi sai nhãn, mục 1). Mô hình học rằng một số kiểu flow TCP là tấn công DNS, rồi báo nhầm các flow TCP bình thường của ngày mới. Điều này cũng giải thích vì sao 41–55% vector SYN flood (TCP) bị gọi là DNS hoặc phản xạ. Cần kiểm chứng (mục 8).
- **BENIGN ngày 03-11 cũng không có flow UDP nào có gói ≥ 1.000 byte** (0/45.307). Cả hai ngày của CIC-DDoS2019 đều không chứa loại lưu lượng hợp lệ dễ bị nhầm nhất (QUIC, DNSSEC, video), nên hạn chế lớn của Bước 4 **không giải quyết được bằng bộ dữ liệu này**.

## 7. Trả lời RQ3

**Mô hình học trên các giao thức phản xạ khác có phát hiện được DNS không?** Có. Một mô hình chưa từng thấy DNS phát hiện 99,4% vector DNS (99,24% vector không trùng giao thức nào; 99,99% tính theo flow), với FPR 0,06%. Một giao thức phản xạ mới ở ngày khác (Portmap) cũng được phát hiện 97,2% vector. Khả năng này phụ thuộc vào độ đa dạng của dữ liệu huấn luyện: học từ một giao thức đơn lẻ cho 72–99% tùy giao thức, học từ nhiều giao thức tốt hơn mọi giao thức đơn lẻ.

**DNS hay bị nhầm với giao thức nào?** MSSQL, LDAP, SNMP và NetBIOS. Năm giao thức này tạo thành một cụm có 22–36% vector giống hệt nhau. Khi phải nêu tên giao thức, mô hình chỉ nhận đúng 59% flow DNS; một nửa số lỗi là không thể tránh do vector giống hệt, nửa còn lại do thống kê mức flow quá giống nhau.

**Kết luận chung:** trên CIC-DDoS2019, các đặc trưng mức flow đủ để **phát hiện** tấn công phản xạ một cách tổng quát, nhưng **không đủ để định danh** đó là DNS. Bộ phát hiện "DNS" của Bước 4 thực chất phát hiện tấn công lưu lượng lớn qua UDP (kể cả UDP flood). Về mặt phòng thủ, điều này chấp nhận được, vì các biện pháp giảm thiểu cho tấn công phản xạ là tương tự nhau (lọc giả mạo nguồn, giới hạn tốc độ UDP đi vào). Muốn định danh giao thức cần thông tin mà bộ dữ liệu này không cung cấp đúng: cổng nguồn (ở đây không phải 53) hoặc nội dung gói.

## 8. Cập nhật hạn chế và việc cho Bước 6

**Hạn chế bổ sung cho báo cáo:**

- FPR đo trên ngày 01-12 (0,11–0,24%) **đánh giá thấp** FPR trên dữ liệu mới: ngày 03-11 cho 1,5–2,0%.
- Không ngày nào có BENIGN là UDP gói lớn; FPR với lưu lượng hợp lệ dạng này chưa được đo.
- URG Flag Count là lỗi của CICFlowMeter và chỉ mã hóa TCP/UDP.
- Bước 5 chỉ dùng một seed, và lấy mẫu tối đa 40.000 vector cho NTP, SSDP (trong khoảng 1,1 triệu và 658 nghìn).

**Việc đề xuất cho Bước 6 (phân tích lỗi):**

1. **Kiểm chứng giả thuyết báo nhầm TCP:** huấn luyện lại mô hình DNS **không có dòng nghi sai nhãn** rồi chạy lại kiểm tra ngày 03-11. Nếu FPR trên BENIGN TCP giảm mạnh, nhiễu nhãn của CIC-DDoS2019 là nguyên nhân chính gây báo nhầm trên dữ liệu mới.
2. **Phân tích nhầm lẫn DNS ↔ MSSQL, LDAP, SNMP:** so sánh phân phối các đặc trưng quan trọng của những dòng DNS bị đoán sai với đúng giao thức mà chúng bị nhầm.
3. **Xem 46 flow BENIGN UDP và một mẫu trong 800 flow BENIGN TCP** bị báo nhầm ở ngày 03-11: chúng có đặc điểm gì chung?
