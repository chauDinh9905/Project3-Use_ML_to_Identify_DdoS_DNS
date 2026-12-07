# Ghi chú Bước 4: Huấn luyện và so sánh mô hình (DrDoS_DNS so với BENIGN)

Nguồn số liệu: `reports/buoc4_huan_luyen.txt` (chạy đầy đủ, 5 seed, có mục 7; tổng thời gian 9,2 phút) và kết quả kiểm tra nhanh ở mục 4.5. Đạt **Mốc 2** ngày 07/12/2026, sớm 6 ngày so với hạn 13/12.

Kiểm tra tính toàn vẹn: tái tạo `split_ngau_nhien` bằng seed 42 khớp với Bước 3; tập test có 4.948 BENIGN + 7.097 DrDoS_DNS ở cả hai cách chia; file dự đoán có đúng 144.540 dòng (12.045 × 6 mô hình × 2 cách chia).

---

## 1. Bảng so sánh mô hình (Mốc 2)

Trung bình ± độ lệch chuẩn trên test qua 5 seed; FP/FN là số lỗi của seed 42. Ngưỡng chọn trên val. Mốc tham chiếu: mô hình "luôn đoán tấn công" có F1 ≈ 0,74, PR-AUC đoán bừa ≈ 0,59.

**Chia ngẫu nhiên (`split_ngau_nhien`)**

| Mô hình | F1 | Recall | FPR | PR-AUC | FP / FN | Tổng lỗi |
|---|---|---|---|---|---|---|
| Luật một ngưỡng (Fwd Packet Length Min) | 0,9568 ± 0,0013 | 0,9262 ± 0,0024 | 1,41% ± 0,16% | 0,9599 | 58 / 534 | 592 |
| Cây một tầng | (giống hệt luật một ngưỡng) | | | | | |
| Logistic Regression | 0,9857 ± 0,0009 | 0,9777 ± 0,0022 | 0,88% ± 0,34% | 0,9979 | 24 / 155 | 179 |
| Decision Tree | 0,9956 ± 0,0011 | 0,9965 ± 0,0017 | 0,76% ± 0,44% | 0,9989 | 20 / 41 | 61 |
| Random Forest | 0,9989 ± 0,0003 | 0,9989 ± 0,0005 | 0,16% ± 0,07% | 0,9999 | 10 / 7 | 17 |
| **LightGBM** | **0,9993 ± 0,0001** | **0,9994 ± 0,0004** | **0,11% ± 0,04%** | ≈ 1,0000 | 8 / 1 | **9** |

**Chia theo thời gian (`split_thoi_gian`)**

| Mô hình | F1 | Recall | FPR | PR-AUC | FP / FN | Tổng lỗi |
|---|---|---|---|---|---|---|
| Luật một ngưỡng / Cây một tầng | 0,9278 | 0,8725 | 1,17% | 0,9395 | 58 / 905 | 963 |
| Logistic Regression | 0,9698 | 0,9427 | 0,20% | 0,9957 | 10 / 407 | 417 |
| Decision Tree | 0,9952 ± 0,0001 | 0,9935 | 0,45% ± 0,03% | 0,9989 | 24 / 46 | 70 |
| Random Forest | 0,9980 ± 0,0001 | 0,9977 ± 0,0002 | 0,24% ± 0,03% | 0,9998 | 11 / 17 | 28 |
| **LightGBM** | **0,9981 ± 0,0001** | **0,9978 ± 0,0001** | **0,23% ± 0,03%** | ≈ 1,0000 | 12 / 16 | **28** |

Với `split_thoi_gian`, luật một ngưỡng và Logistic Regression có độ lệch chuẩn bằng 0 vì cách chia cố định và hai mô hình này không có thành phần ngẫu nhiên.

**Kiểm định McNemar (LightGBM so với từng mô hình, seed 42):**

- LightGBM tốt hơn có ý nghĩa thống kê (p < 0,001) so với luật một ngưỡng, Logistic Regression và Decision Tree, ở cả hai cách chia.
- **LightGBM và Random Forest không khác nhau có ý nghĩa:** p = 0,057 (chia ngẫu nhiên, b = 11, c = 3) và p = 1,0 (chia theo thời gian, b = c = 6). Hai mô hình này ngang nhau; không nên viết "LightGBM tốt nhất" mà là "hai mô hình tổ hợp cây cho kết quả tương đương và tốt nhất".

**Nhận xét:**

- Một luật một ngưỡng đã đạt F1 0,957 (chia ngẫu nhiên), cao hơn nhiều mốc 0,74. Cây một tầng tự tìm ra đúng phép chia đó, xác nhận kích thước gói chiều đi là tín hiệu đơn lẻ mạnh nhất.
- Học máy thêm khoảng 4 điểm F1 (chia ngẫu nhiên) và 7 điểm (chia theo thời gian) so với luật. Tính theo số lỗi, mức cải thiện rõ hơn nhiều: từ 592 xuống 9 lỗi (giảm 98%), và từ 963 xuống 28 lỗi (giảm 97%).
- Luật một ngưỡng bỏ lọt 7,5% vector tấn công (8,5% tính theo flow gốc): khoảng 1/12 lưu lượng tấn công không có dạng "gói lớn" điển hình. Đây là phần học máy xử lý được mà luật không làm được.
- Độ lệch chuẩn của hai mô hình tổ hợp cây rất nhỏ (≤ 0,0003 F1), nên kết quả ổn định, không phụ thuộc cách chia ngẫu nhiên.

## 2. Chia ngẫu nhiên so với chia theo thời gian

| Mô hình | Recall ngẫu nhiên | Recall thời gian | Chênh lệch |
|---|---|---|---|
| Luật một ngưỡng | 0,9262 | 0,8725 | −5,4 điểm |
| Logistic Regression | 0,9777 | 0,9427 | −3,5 điểm |
| Decision Tree | 0,9965 | 0,9935 | −0,3 điểm |
| Random Forest | 0,9989 | 0,9977 | −0,1 điểm |
| LightGBM | 0,9994 | 0,9978 | −0,2 điểm |

(So sánh Recall, vì BENIGN ở hai cách chia đều chia ngẫu nhiên nên FPR gần như đo cùng một thứ.)

- Chia theo thời gian khó hơn với mọi mô hình: các phút tấn công cuối có kiểu flow chưa xuất hiện trong các phút đầu.
- Mô hình càng đơn giản thì càng giảm mạnh. Hai mô hình tổ hợp cây gần như không bị ảnh hưởng.
- **Gần như toàn bộ lỗi bỏ lọt của LightGBM ở chia theo thời gian là dòng `nghi_sai_nhan`:** 15 trong 16 FN (Recall trên dòng nghi sai nhãn 0,9703, trên dòng còn lại 0,9998). Tập test theo thời gian cũng chứa nhiều dòng nghi sai nhãn hơn (505 so với 276 ở chia ngẫu nhiên), tức các dòng này tập trung ở cuối dòng thời gian tấn công. Nếu chúng thật sự bị gán nhãn sai, thì trên lưu lượng tấn công thật, LightGBM gần như không giảm hiệu năng theo thời gian.

## 3. Thí nghiệm phụ

### 3.1. Bỏ các cột "đường tắt" (seed 42, F1 trên test)

| Biến thể | Cột bị bỏ | LightGBM ngẫu nhiên | LightGBM thời gian | LogReg thời gian |
|---|---|---|---|---|
| Đầy đủ | (không) | 0,9994 | 0,9980 | 0,9698 |
| `bo_Inbound` | Inbound | 0,9984 | 0,9980 | 0,9703 |
| `bo_Inbound_InitWin` | + Init_Win_bytes (2 cột) | 0,9958 | 0,9911 | 0,9703 |
| `bo_duong_tat` | + Protocol | 0,9955 | 0,9918 | 0,9699 |

Bỏ cả 4 cột làm F1 của LightGBM giảm 0,4–0,6 điểm và Recall theo thời gian giảm từ 0,9977 xuống 0,9863. Mô hình **có dùng** các cột này, nhưng **không phụ thuộc** vào chúng: không có chúng, F1 vẫn trên 0,99. Trên test đã bỏ dòng nghi sai nhãn, mức giảm còn nhỏ hơn (0,9994 → 0,9988 và 0,9990 → 0,9979).

### 3.2. Phép thử né tránh: bỏ nhóm kích thước gói

| Biến thể | LightGBM ngẫu nhiên | LightGBM thời gian | Random Forest thời gian |
|---|---|---|---|
| Đầy đủ | 0,9994 | 0,9980 | 0,9980 |
| Bỏ 8 cột kích thước gói | 0,9989 | 0,9981 | 0,9979 |
| Bỏ kích thước gói và tốc độ (10 cột) | 0,9991 | 0,9978 | 0,9977 |

Bỏ toàn bộ thông tin kích thước gói **gần như không làm giảm** hiệu năng. Mô hình không dựa vào riêng "gói 1.472 byte": đổi kích thước phản hồi (chọn loại truy vấn khác) không đủ để né trên bộ dữ liệu này. Lưu ý: thí nghiệm chưa bỏ **đồng thời** nhóm kích thước gói và nhóm "đường tắt", nên chưa biết mô hình còn lại bao nhiêu khi mất cả hai (xem mục 7).

### 3.3. Dòng nghi sai nhãn (`bo_nghi_sai_nhan`)

Bỏ các dòng `nghi_sai_nhan` khỏi train và val (test giữ nguyên):

| | LightGBM ngẫu nhiên | LightGBM thời gian |
|---|---|---|
| F1 trên test đầy đủ | 0,9994 → 0,9813 | 0,9980 → 0,9640 |
| Recall trên test đầy đủ | 0,9999 → 0,9636 | 0,9977 → 0,9307 |
| FPR | 0,16% → 0,04% | 0,24% → 0,04% |
| F1 trên test sạch (bỏ dòng nghi sai nhãn) | 0,9994 → 0,9999 | 0,9990 → 0,9998 |

- Mô hình không được thấy các dòng nghi sai nhãn khi học sẽ xếp **khoảng 93–97% số dòng này là BENIGN** (258/276 và 492/505 dòng). Nói cách khác, chúng giống lưu lượng bình thường hơn là tấn công. Kết hợp với EDA (toàn bộ tấn công thật đi từ 172.16.0.5, còn các dòng này thì không), đây là bằng chứng mạnh rằng **chúng bị gán nhãn sai** trong CIC-DDoS2019, nhiều khả năng do gán nhãn theo khung thời gian.
- Học trên các dòng này khiến mô hình coi một vùng "giống bình thường" là tấn công, nên FPR trên BENIGN thật cao hơn: bỏ các dòng này thì FPR giảm ở mọi mô hình, phần lớn từ **2 đến 6 lần** (ví dụ LightGBM: 0,16% → 0,04% và 0,24% → 0,04%).
- Quyết định: giữ cấu hình đầy đủ làm kết quả chính (không phụ thuộc vào quy tắc gắn cờ của mình), và báo cáo thí nghiệm này như **phân tích độ nhạy với nhiễu nhãn**. Đây là một phát hiện riêng cho mục hạn chế của bộ dữ liệu.

### 3.4. Mức thổi phồng khi không khử trùng (mục 7)

Mẫu dữ liệu gốc: toàn bộ 3.402 BENIGN của file DNS + 1/25 số dòng tấn công (202.845 dòng), chia ngẫu nhiên.

- **96,88% dòng test có vector giống hệt một dòng train.** Phần lớn bài kiểm tra là những dòng mô hình đã thấy khi học.
- Mô hình "luôn đoán tấn công" đạt accuracy **98,35%** mà không học gì; accuracy của LightGBM là 99,98%. Accuracy trên dữ liệu gốc gần như không phân biệt được mô hình tốt với mô hình vô dụng.

| Mô hình | Recall trên test gốc | Recall trên vector test chưa từng thấy | Chênh lệch |
|---|---|---|---|
| Luật một ngưỡng | 0,9866 | 0,9153 | −7,1 điểm |
| Logistic Regression | 0,9997 | 0,9796 | −2,0 điểm |
| Decision Tree | 0,9998 | 0,9883 | −1,2 điểm |
| Random Forest | 0,9999 | 0,9927 | −0,7 điểm |
| LightGBM | 0,9999 | 0,9912 | −0,9 điểm |

- Đánh giá trên dữ liệu chưa khử trùng **thổi phồng Recall từ 0,7 đến 7 điểm**, mạnh nhất với mô hình đơn giản. Trên dữ liệu gốc, luật một ngưỡng trông gần như hoàn hảo (Recall 98,7%), che mất việc nó bỏ lọt khoảng 8,5% vector mới.
- Hạn chế của phép so sánh: tập BENIGN ở mẫu gốc chỉ có 681 dòng test (từ file DNS), còn tập đã khử trùng gom BENIGN từ 8 file. Vì vậy chỉ so sánh Recall; FPR hai bên không cùng thước đo.

## 4. Góc nhìn an ninh mạng

| Vấn đề | Kết quả |
|---|---|
| Mô hình học dấu vết testbed | **Có dấu hiệu rõ.** Đặc trưng được dùng nhiều nhất là Inbound, Init_Win_bytes, Protocol và URG Flag Count: chúng mã hóa "flow UDP một chiều đi vào nạn nhân". Trong tập BENIGN, **không có flow UDP nào có gói ≥ 1.000 byte (0/24.737)**, nên trên bộ dữ liệu này "UDP gói lớn đi vào" chỉ xuất hiện ở tấn công. Kết luận phải giới hạn ở "phát hiện flow giống DrDoS_DNS trong CIC-DDoS2019" |
| Né tránh bằng đổi kích thước gói | Bỏ toàn bộ nhóm kích thước gói, F1 của LightGBM vẫn 0,998–0,999. Đổi kích thước phản hồi **không đủ** để né. Nhưng các tín hiệu còn lại (UDP, một chiều, đi vào) là bản chất của mọi phản xạ qua UDP, nên chính chúng cũng dễ bắt nhầm lưu lượng UDP hợp lệ |
| Báo động nhầm với UDP gói lớn hợp lệ | **Không đo được**: dữ liệu không có loại lưu lượng này. FPR đo được (0,11–0,23%) là **giới hạn dưới lạc quan**; trên mạng thật có QUIC, phản hồi DNSSEC, video, FPR nhiều khả năng cao hơn |
| FPR ở quy mô vận hành | FPR 0,11% (chia ngẫu nhiên) đến 0,23% (chia theo thời gian) tương ứng khoảng **1.100–2.300 cảnh báo sai trên mỗi triệu flow bình thường**. Tính theo flow gốc, LightGBM chặn 100% (ngẫu nhiên) và 99,63% (thời gian) lưu lượng tấn công |

## 5. Đặc trưng quan trọng (RQ2)

Xáo trộn theo nhóm cột trên val (mức tăng log loss, càng lớn càng quan trọng):

| Nhóm | LightGBM ngẫu nhiên | LightGBM thời gian | RF ngẫu nhiên | RF thời gian |
|---|---|---|---|---|
| Inbound (1 cột) | **0,078** | **0,141** | **0,166** | 0,182 |
| Giao thức và cờ (6 cột) | 0,064 | 0,038 | 0,133 | 0,125 |
| Init_Win_bytes (2 cột) | 0,047 | 0,038 | 0,109 | 0,095 |
| Kích thước gói (8 cột) | 0,041 | 0,099 | 0,161 | **0,203** |
| Chiều ngược (13 cột) | 0,006 | 0,004 | 0,156 | 0,121 |
| Thời gian (13 cột) | 0,002 | ≈ 0 | 0,082 | 0,067 |
| Tốc độ (3 cột) | ≈ 0 | ≈ 0 | 0,078 | 0,077 |

- **Không có một đặc trưng quyết định duy nhất.** Thông tin phân biệt lặp lại ở nhiều nhóm: hướng và giao thức, kích thước gói, chiều ngược. Bỏ bất kỳ một nhóm nào (mục 3), F1 vẫn trên 0,99, vì nhóm còn lại bù vào.
- Mô hình đã huấn luyện **ưu tiên Inbound và nhóm giao thức/Init_Win** trước kích thước gói, dù theo mutual information thì Inbound chỉ đứng thứ 10 và Init_Win_bytes_forward thứ 26. Mutual information xét từng cột riêng lẻ, còn mô hình chọn cột cho phép chia gọn nhất khi kết hợp.
- LightGBM tập trung vào ít cột (30/47 cột có tầm quan trọng ≈ 0; tương quan hạng với MI 0,40), còn Random Forest dùng rải rác nhiều cột hơn (5/47 ≈ 0; tương quan với MI 0,79).
- Nhóm tốc độ, dù đứng thứ 3 theo MI, gần như không được LightGBM dùng: thông tin của nó trùng với kích thước gói và thời lượng flow.
- **Điểm đáng ngờ:** URG Flag Count đứng thứ 3 với LightGBM và thứ 6 với Random Forest, trong khi flow tấn công là UDP (không có cờ TCP). Cần kiểm tra phân bố của cột này theo nhãn (mục 7); có thể đây là một lỗi khác của CICFlowMeter.

## 6. Lỗi rơi vào đâu (LightGBM, seed 42)

- **Bỏ lọt (FN):** 1 dòng (ngẫu nhiên) và 16 dòng (thời gian). Ở cả hai cách chia, gần như toàn bộ là dòng `nghi_sai_nhan` (1/1 và 15/16).
- **Dòng trùng vector với tấn công khác** (`xung_dot_tan_cong`, khoảng 23% số dòng DNS) **không khó hơn**: Recall 1,0 và 0,9994. Các vector này là dạng tấn công điển hình mà nhiều giao thức phản xạ cùng sinh ra.
- **Chặn nhầm (FP):** 8 dòng (ngẫu nhiên) và 12 dòng (thời gian), đến từ BENIGN của file LDAP (3/249, FPR 1,2%), NTP (3–6/2.634) và DNS (2–3/611). BENIGN của MSSQL, NetBIOS, SNMP, SSDP, UDP: không có FP.
- **Recall theo flow gốc** (mỗi vector nhân với số lần xuất hiện):

| Mô hình | Ngẫu nhiên: theo vector / theo flow | Thời gian: theo vector / theo flow |
|---|---|---|
| Luật một ngưỡng | 0,925 / 0,915 | 0,872 / 0,880 |
| Logistic Regression | 0,978 / 0,999 | 0,943 / 0,949 |
| LightGBM | 0,9999 / 1,000 | 0,9978 / 0,9963 |

Với Logistic Regression ở chia ngẫu nhiên, Recall theo flow cao hơn hẳn theo vector: các vector bị bỏ sót là kiểu hiếm. Với luật một ngưỡng thì ngược lại: các flow bị bỏ sót là kiểu khá phổ biến (khoảng 8,5% lưu lượng tấn công).

- **Ngưỡng:** ngưỡng của LightGBM chọn trên val rất thấp (0,17 và 0,02), nhiều khả năng vì ngưỡng bị kéo xuống để bắt các dòng nghi sai nhãn trong val. Dùng ngưỡng mặc định 0,5 thì F1 gần như không đổi (chênh ≤ 0,0004), nên kết quả không nhạy với ngưỡng. Logistic Regression thì nhạy hơn: ở chia theo thời gian, ngưỡng 0,5 cho F1 0,974, cao hơn ngưỡng chọn trên val (0,970).

## 7. Việc cần kiểm tra trước hoặc trong Bước 5

1. **Ablation kết hợp:** bỏ đồng thời nhóm "đường tắt" (Inbound, Init_Win_bytes, Protocol), URG Flag Count và nhóm kích thước gói, để biết mô hình còn lại bao nhiêu khi chỉ dựa vào thời gian, tốc độ và chiều ngược.
2. **Kiểm tra URG Flag Count:**
   ```python
   import polars as pl
   d = pl.read_parquet("data/processed/dns_binary.parquet")
   print(d.group_by("Label", "Protocol").agg(pl.len(), pl.col("URG Flag Count").mean(),
         (pl.col("URG Flag Count") > 0).mean().alias("ti_le_khac_0")).sort("Label", "Protocol"))
   ```
3. **Lưới tham số chạm biên** (chỉ ảnh hưởng nhỏ vì điểm đã gần trần): Logistic Regression chọn C = 10 (giá trị lớn nhất) ở chia ngẫu nhiên; LightGBM chọn `num_leaves = 15` (nhỏ nhất) và `min_child_samples = 50` (lớn nhất). Có thể bỏ qua.
4. **Bước 5 (thí nghiệm tổng quát hóa):** kiểm tra báo nhầm trên dữ liệu ngày 03-11 có ý nghĩa đặc biệt, vì tập BENIGN hiện tại không có UDP gói lớn.

## 8. Trả lời tạm thời cho các câu hỏi nghiên cứu

- **RQ1:** sau khi khử trùng và bỏ cột định danh, mô hình tổ hợp cây (LightGBM, Random Forest) phân biệt DrDoS_DNS với BENIGN với F1 0,998–0,999, FPR 0,11–0,24%, ổn định qua 5 seed. Một luật một ngưỡng đạt 0,93–0,96; học máy giảm số lỗi khoảng 97–98%. Trên dữ liệu chưa khử trùng, Recall bị thổi phồng 0,7–7 điểm.
- **RQ2:** không có đặc trưng quyết định duy nhất. Mô hình dựa chủ yếu vào dấu hiệu "flow UDP một chiều đi vào" (Inbound, giao thức, Init_Win_bytes) và kích thước gói; mỗi nhóm đều gần như đủ một mình. Mức tin cậy của kết luận bị giới hạn vì BENIGN không chứa UDP gói lớn.
- **RQ3:** chưa trả lời (Bước 5). Số liệu ban đầu: 23% số dòng DNS có vector trùng với MSSQL, SNMP, LDAP.
