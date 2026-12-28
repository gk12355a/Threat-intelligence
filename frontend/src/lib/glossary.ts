export interface GlossaryEntry {
  term: string;
  short: string;
  detail: string;
}

export const GLOSSARY: Record<string, GlossaryEntry> = {
  IOC: {
    term: 'IOC (Indicator of Compromise)',
    short: 'Dấu hiệu xâm nhập hệ thống.',
    detail: 'Là các thực thể kỹ thuật giúp phát hiện tấn công như địa chỉ IP, tên miền, URL, mã băm (MD5/SHA1/SHA256) của mã độc hoặc email lừa đảo.',
  },
  C2: {
    term: 'C2 / C&C (Command and Control)',
    short: 'Máy chủ điều khiển mã độc từ xa.',
    detail: 'Hạ tầng mà kẻ tấn công dùng để gửi lệnh, nhận dữ liệu đánh cắp hoặc cập nhật payload cho máy nạn nhân.',
  },
  DEFANG: {
    term: 'Defang (Vô hiệu hóa liên kết)',
    short: 'Biến URL/IP nguy hiểm thành văn bản không thể bấm nhầm.',
    detail: 'Ví dụ chuyển https://evil.com thành hXXps://evil[.]com để chuyên viên SOC chia sẻ trong báo cáo hoặc email mà không vô tình kích hoạt truy cập độc hại.',
  },
  REFANG: {
    term: 'Refang (Chuẩn hóa ngược)',
    short: 'Khôi phục chuỗi defang để tra cứu API.',
    detail: 'Hệ thống tự chuyển hXXps://bad[.]example[.]com về https://bad.example.com ở tầng backend trước khi gửi truy vấn CTI.',
  },
  CONFIDENCE: {
    term: 'Confidence (Độ tin cậy)',
    short: 'Mức độ chắc chắn của kết luận từ nguồn CTI.',
    detail: 'HIGH khi nhiều nguồn uy tín đồng thuận với tín hiệu rõ ràng và dữ liệu mới; LOW hoặc NONE khi tín hiệu ít hoặc cũ.',
  },
  MITRE: {
    term: 'MITRE ATT&CK',
    short: 'Khung phân loại chiến thuật & kỹ thuật tấn công.',
    detail: 'Chuẩn toàn cầu ánh xạ hành vi kẻ tấn công theo Tactic (ví dụ Initial Access) và Technique ID (ví dụ T1566 Phishing).',
  },
  SSRF: {
    term: 'SSRF (Server-Side Request Forgery)',
    short: 'Tấn công ép máy chủ truy cập mạng nội bộ.',
    detail: 'PrivateIpGuard chặn 127.0.0.1, 10.x, 172.16-31.x, 192.168.x, 169.254.169.254 (cloud metadata) để kẻ tấn công không thể dò quét nội bộ qua tính năng tra cứu URL/webhook.',
  },
  STIX: {
    term: 'STIX 2.1',
    short: 'Định dạng JSON chuẩn quốc tế trao đổi CTI.',
    detail: 'Structured Threat Information Expression giúp xuất IOC, Malware, Campaign và mối quan hệ sang SIEM, TIP hoặc MISP khác.',
  },
  SIGMA: {
    term: 'Sigma Rule',
    short: 'Rule phát hiện log trung lập với SIEM.',
    detail: 'Viết bằng YAML mô tả dấu hiệu trên log Windows/Linux/Proxy/Firewall, sau đó có thể chuyển đổi sang Splunk, Elastic hay QRadar.',
  },
  YARA: {
    term: 'YARA Rule',
    short: 'Rule nhận diện mẫu mã độc dựa trên chuỗi/byte.',
    detail: 'Thường dùng khi điều tra tập tin, bộ nhớ hoặc kiểm tra mã băm SHA-256 trong quy trình săn tìm mối đe dọa (Threat Hunting).',
  },
  SNORT: {
    term: 'Snort Rule',
    short: 'Rule cảnh báo IDS/IPS cho lưu lượng mạng.',
    detail: 'Khớp địa chỉ IP, tên miền DNS hoặc đường dẫn HTTP độc hại ngay trên đường truyền mạng. Luôn cần kiểm thử trước khi bật production.',
  },
  DLQ: {
    term: 'DLQ (Dead-Letter Queue)',
    short: 'Hàng đợi lưu các tác vụ xử lý lỗi nhiều lần.',
    detail: 'Khi feed hoặc tác vụ nền thất bại vượt quá số lần retry lũy tiến, thông điệp được chuyển sang DLQ để quản trị viên kiểm tra và Requeue lại.',
  },
  TTL: {
    term: 'TTL (Time To Live)',
    short: 'Thời gian lưu trữ cache trước khi hết hạn.',
    detail: 'Giúp giảm gọi lặp API bên thứ ba (tiết kiệm quota VirusTotal/AbuseIPDB) và vẫn đảm bảo dữ liệu được làm mới định kỳ.',
  },
  UNKNOWN_VS_BENIGN: {
    term: 'UNKNOWN khác hoàn toàn BENIGN',
    short: 'Chưa có dữ liệu ≠ An toàn!',
    detail: 'BENIGN (xanh lá) nghĩa là các nguồn đã xác minh sạch. UNKNOWN (xám) nghĩa là chưa từng thấy dữ liệu hoặc nguồn lỗi — tuyệt đối không được tô xanh gây chủ quan trong SOC.',
  },
  TOKEN_VERSION: {
    term: 'token_version (Thu hồi JWT tức thì)',
    short: 'Số phiên bản token giúp vô hiệu hóa JWT cũ.',
    detail: 'Mỗi khi đổi mật khẩu, đổi vai trò, khóa hoặc xóa user, server tăng token_version trong DB khiến mọi JWT phát hành trước đó lập tức bị trả 401.',
  },
  CSV_INJECTION: {
    term: 'CSV Formula Injection',
    short: 'Chặn công thức Excel độc hại khi xuất CSV.',
    detail: 'Giá trị bắt đầu bằng =, +, -, @ sẽ được thêm tiền tố an toàn trước khi xuất để tránh thực thi lệnh khi mở bằng Excel.',
  },
  FRESHNESS_DECAY: {
    term: 'Freshness Decay (Suy giảm độ mới)',
    short: 'Trọng số giảm dần theo tuổi của dữ liệu CTI.',
    detail: 'Báo cáo IP độc hại hôm nay có độ tin cậy cao hơn nhiều so với báo cáo từ 6 tháng trước vì IP có thể đã đổi chủ.',
  },
  MOCK_VS_LIVE: {
    term: 'Chế độ MOCK / LIVE / CACHED',
    short: 'Nguồn gốc dữ liệu trả về cho phân tích viên.',
    detail: 'LIVE gọi trực tiếp API ngoài khi đã cấu hình key; MOCK dùng dữ liệu mô phỏng phục vụ lab; CACHED trả kết quả còn hạn TTL.',
  },
};
