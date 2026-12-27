const pptxgen = require("pptxgenjs");
const { applyTheme } = require("C:/Users/Qkhan/.claude/skills/synced/22a851f7-7993-4bd8-bb45-78107a2581f1_fbc5692e-1064-44c1-b074-a02d0294396e/pptx/scripts/apply_theme.js");

const THEME = {
  name: "T15 Honeypot",
  headFontFace: "Cambria",
  bodyFontFace: "Calibri",
  colors: {
    dk1: "0B1F2A", lt1: "FFFFFF", dk2: "12343F", lt2: "EDF2F4",
    accent1: "F2A900", accent2: "1C7C8C", accent3: "D1495B",
    accent4: "6B8F71", accent5: "7A8B94", accent6: "3A5A67",
    hlink: "1C7C8C", folHlink: "7A8B94",
  },
};
const HEX = { navy: "0B1F2A", teal: "1C7C8C", amber: "F2A900", red: "D1495B", grey: "7A8B94", pale: "EDF2F4", ink: "12343F" };

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.33 x 7.5
pres.theme = { headFontFace: THEME.headFontFace, bodyFontFace: THEME.bodyFontFace };
pres.title = "T15 - Adaptive Honeypot Response with ML";
pres.author = "Nhóm G06";
const C = pres.SchemeColor;

pres.defineSlideMaster({
  title: "TITLE_DARK",
  background: { color: HEX.navy },
  objects: [
    { placeholder: { options: { name: "title", type: "title", x: 0.8, y: 2.0, w: 11.7, h: 1.8, fontSize: 44, bold: true, color: C.background1, valign: "bottom", margin: 0 }, text: "" } },
    { placeholder: { options: { name: "body", type: "body", x: 0.8, y: 4.1, w: 11.7, h: 3.0, fontSize: 20, color: "CADCE3", valign: "top", margin: 0 }, text: "" } },
  ],
});
pres.defineSlideMaster({
  title: "CONTENT",
  background: { color: "FFFFFF" },
  slideNumber: { x: 12.3, y: 7.0, w: 0.6, h: 0.3, fontSize: 11, color: HEX.grey, align: "right" },
  objects: [
    { placeholder: { options: { name: "title", type: "title", x: 0.6, y: 0.4, w: 12.1, h: 1.0, fontSize: 32, bold: true, color: C.text1, valign: "middle", margin: 0 }, text: "" } },
  ],
});

const W = 13.33;
let n = 0;
function content(title, notes) {
  const s = pres.addSlide({ masterName: "CONTENT" });
  s.addText(title, { placeholder: "title" });
  s.addNotes(notes);
  n++;
  return s;
}
const tb = (s, text, o) => s.addText(text, Object.assign({ isTextBox: true, margin: 0, fontFace: "Calibri", color: HEX.navy, fontSize: 16, valign: "top" }, o));
const card = (s, x, y, w, h, fill, name) =>
  s.addShape(pres.ShapeType.roundRect, { x, y, w, h, fill: { color: fill || HEX.pale }, line: { type: "none" }, rectRadius: 0.08, objectName: name || "card" });
function stat(s, x, y, w, big, label, color, size) {
  card(s, x, y, w, 1.9, HEX.pale, "stat card");
  tb(s, big, { x: x + 0.25, y: y + 0.2, w: w - 0.5, h: 0.9, fontSize: size || 40, bold: true, fontFace: "Cambria", color: color || HEX.teal, valign: "middle" });
  tb(s, label, { x: x + 0.25, y: y + 1.1, w: w - 0.5, h: 0.7, fontSize: 14, color: HEX.ink });
}
const chartFont = { catAxisLabelFontFace: "+mn-lt", valAxisLabelFontFace: "+mn-lt", dataLabelFontFace: "+mn-lt", legendFontFace: "+mn-lt", titleFontFace: "+mn-lt" };

/* 1. Title */
{
  const s = pres.addSlide({ masterName: "TITLE_DARK" });
  s.addText("Adaptive Honeypot Response with ML", { placeholder: "title" });
  s.addText([
    { text: "T15 · NT522 · Nhóm G06", options: { breakLine: true } },
    { text: "Phân loại hành vi kẻ tấn công và đáp trả thích ứng trên Cowrie" },
  ], { placeholder: "body" });
  s.addShape(pres.ShapeType.ellipse, { x: 10.9, y: 0.7, w: 1.6, h: 1.6, fill: { color: HEX.amber }, line: { type: "none" }, objectName: "motif" });
  s.addNotes("Mở đầu: giới thiệu đề tài T15, nhóm G06. Mục tiêu: honeypot không chỉ ghi log mà nhận ra ai đang tấn công và phản ứng khác nhau.");
}

/* 2. Problem */
{
  const s = content("Honeypot tĩnh trả lời mọi kẻ tấn công như nhau",
    "Honeypot tĩnh đối xử với bot, người và kẻ tải mã độc giống nhau. Ý tưởng: phân loại hành vi trong phiên theo thời gian thực, rồi chọn hành động đáp trả. Ba câu hỏi đánh giá: Q1 bộ phân loại có đủ tốt trên log thật; Q2 hook thêm bao nhiêu độ trễ; Q3 analyst được lợi gì.");
  const cols = [
    ["Bot tự động", "Quét dồn dập, nhịp đều. Tốn tài nguyên analyst nhưng ít giá trị tình báo.", HEX.red],
    ["Người gõ tay", "Khám phá thủ công. Giữ họ ở lại lâu hơn sẽ lộ thêm hành vi.", HEX.teal],
    ["Tải mã độc", "Tải và chạy tệp. Cần thu thập mẫu và IoC, không nên can thiệp.", HEX.amber],
  ];
  cols.forEach(([h, d, col], i) => {
    const x = 0.6 + i * 4.15;
    card(s, x, 1.8, 3.85, 2.6, HEX.pale, "persona card");
    s.addShape(pres.ShapeType.ellipse, { x: x + 0.3, y: 2.05, w: 0.5, h: 0.5, fill: { color: col }, line: { type: "none" }, objectName: "persona dot" });
    tb(s, h, { x: x + 0.3, y: 2.7, w: 3.3, h: 0.5, fontSize: 22, bold: true, fontFace: "Cambria" });
    tb(s, d, { x: x + 0.3, y: 3.25, w: 3.3, h: 1.0, fontSize: 15, color: HEX.ink });
  });
  tb(s, [
    { text: "Ý tưởng: ", options: { bold: true, color: HEX.teal } },
    { text: "phân loại phiên theo từng lệnh (6 lớp hành vi) rồi chọn một trong 4 hành động đáp trả." },
  ], { x: 0.6, y: 4.9, w: 12.1, h: 0.6, fontSize: 20 });
  tb(s, "Q1  Bộ phân loại có đủ tốt trên log thật?    Q2  Hook thêm bao nhiêu độ trễ?    Q3  Analyst được lợi gì?", { x: 0.6, y: 5.8, w: 12.1, h: 0.5, fontSize: 16, color: HEX.grey });
}

/* 3. Architecture */
{
  const s = content("Kiến trúc: hook trong Cowrie gọi sidecar quyết định",
    "Luồng: kẻ tấn công SSH vào Cowrie. Plugin đầu ra t15adaptive gửi lệnh tới sidecar chạy trên máy chủ. Sidecar trích đặc trưng, phân loại 6 lớp, chính sách luật chọn hành động. Giới hạn 50 ms, lỗi hoặc timeout thì quay về static_default (fail-open). Toàn bộ trong mạng host-only 192.168.56.0/24, không ra Internet.");
  const boxes = [
    ["Kẻ tấn công", "SSH, cổng 2222", HEX.grey],
    ["Cowrie + hook\nt15adaptive", "VM t15-lab", HEX.teal],
    ["Sidecar (máy chủ)", "Phân loại 6 lớp\n→ chính sách luật", HEX.navy],
    ["Hành động", "áp dụng cho lệnh kế", HEX.amber],
  ];
  boxes.forEach(([h, d, col], i) => {
    const x = 0.6 + i * 3.15;
    s.addShape(pres.ShapeType.roundRect, { x, y: 1.9, w: 2.6, h: 1.9, fill: { color: col }, line: { type: "none" }, rectRadius: 0.08, objectName: "flow box" });
    const light = col !== HEX.amber;
    tb(s, h, { x: x + 0.15, y: 2.0, w: 2.3, h: 0.95, fontSize: 18, bold: true, fontFace: "Cambria", color: light ? "FFFFFF" : HEX.navy, align: "center", valign: "middle" });
    tb(s, d, { x: x + 0.15, y: 2.95, w: 2.3, h: 0.7, fontSize: 14, color: light ? "DCE8EC" : HEX.navy, align: "center", valign: "top" });
    if (i < 3) s.addText("→", { isTextBox: true, x: x + 2.62, y: 2.5, w: 0.5, h: 0.6, fontSize: 28, bold: true, color: HEX.grey, align: "center", margin: 0 });
  });
  const acts = [
    ["static_default", "Giữ hành vi mặc định"],
    ["tarpit_delay", "Trễ 1,5 s"],
    ["mock_rich_output", "Đầu ra giả phong phú"],
    ["early_terminate", "Cắt phiên, từ lệnh thứ 3"],
  ];
  acts.forEach(([a, d], i) => {
    const x = 0.6 + i * 3.15;
    card(s, x, 4.5, 2.95, 1.2, HEX.pale, "action card");
    tb(s, a, { x: x + 0.2, y: 4.62, w: 2.55, h: 0.45, fontSize: 16, bold: true, fontFace: "Courier New", color: HEX.teal });
    tb(s, d, { x: x + 0.2, y: 5.1, w: 2.55, h: 0.5, fontSize: 14, color: HEX.ink });
  });
  tb(s, "Giới hạn 50 ms; lỗi hoặc timeout thì quay về static_default (fail-open).", { x: 0.6, y: 6.1, w: 12.1, h: 0.4, fontSize: 14, color: HEX.grey });
}

/* 4. Classifier: internal vs external */
{
  const s = content("Điểm nội bộ gần 1,0 nhưng log thật chỉ đạt 0,48",
    "Bộ phân loại là Logistic Regression cân bằng lớp, 6 lớp, huấn luyện trên 600 đến 640 phiên: lab tự sinh cộng 400 phiên llm_agent từ Honey for the Agent. Test nội bộ chỉ 86 đến 92 phiên nên điểm bão hòa. Phép kiểm tra thật là 141 phiên Cowrie thật từ Kaggle, gán nhãn tay, không dùng để huấn luyện: macro-F1 0,422 ở v1 và 0,481 ở v2 sau khi thêm kịch bản mirai_bot.");
  s.addChart(pres.charts.BAR, [{ name: "Macro-F1", labels: ["Test nội bộ v1 (86)", "Test nội bộ v2 (92)", "Kaggle v1 (141)", "Kaggle v2 (141)"], values: [0.983, 1.0, 0.422, 0.481] }], Object.assign({
    x: 0.6, y: 1.7, w: 7.4, h: 4.9, barDir: "col",
    chartColors: [HEX.teal], showLegend: false, showValue: true, dataLabelPosition: "outEnd", dataLabelFormatCode: "0.00",
    dataLabelColor: HEX.navy, dataLabelFontSize: 14, catAxisLabelColor: HEX.navy, catAxisLabelFontSize: 13,
    valAxisLabelColor: HEX.grey, valAxisLabelFontSize: 12, valAxisMinVal: 0, valAxisMaxVal: 1.1, valAxisMajorUnit: 0.25,
    valGridLine: { color: "DDE5E8", size: 0.75 }, catGridLine: { style: "none" },
    showTitle: true, title: "Macro-F1 theo tập", titleFontSize: 16, titleColor: HEX.navy,
  }, chartFont));
  card(s, 8.4, 1.7, 4.3, 4.9, HEX.pale, "takeaway card");
  tb(s, "Cách đọc", { x: 8.7, y: 1.9, w: 3.7, h: 0.4, fontSize: 20, bold: true, fontFace: "Cambria" });
  tb(s, [
    { text: "Lab là kịch bản tự sinh; test nội bộ chỉ vài phiên mỗi lớp nên điểm bão hòa.", options: { bullet: true, breakLine: true } },
    { text: "Kaggle là phép kiểm tra duy nhất ngoài phân phối: 141 phiên thật, nhãn gán tay, không dùng để huấn luyện.", options: { bullet: true, breakLine: true } },
    { text: "Thêm kịch bản mirai_bot nâng macro-F1 từ 0,42 lên 0,48.", options: { bullet: true } },
  ], { x: 8.7, y: 2.45, w: 3.7, h: 3.9, fontSize: 15, color: HEX.ink, paraSpaceAfter: 10 });
}

/* 5. Per-class */
{
  const s = content("Trên log thật, bot kiểu Mirai là lớp khó nhất",
    "F1 từng lớp trên 141 phiên Kaggle. brute_force 0,99 và recon_scan 0,85 ổn định. automated_bot tăng từ 0,24 lên 0,48 sau khi thêm Mirai, nhưng vẫn bị nhầm sang malware_delivery. malware_delivery chỉ 0,10. human_interactive chỉ có 1 phiên nên không kết luận được. Đây là phân tích lỗi chính của bộ phân loại.");
  s.addChart(pres.charts.BAR, [
    { name: "v1", labels: ["recon_scan (41)", "brute_force (39)", "malware_delivery (15)", "automated_bot (45)"], values: [0.85, 0.99, 0.04, 0.24] },
    { name: "v2 (+Mirai)", labels: ["recon_scan (41)", "brute_force (39)", "malware_delivery (15)", "automated_bot (45)"], values: [0.85, 0.99, 0.10, 0.48] },
  ], Object.assign({
    x: 0.6, y: 1.6, w: 8.0, h: 5.1, barDir: "col", barGrouping: "clustered",
    chartColors: [HEX.grey, HEX.teal], showLegend: true, legendPos: "b", legendColor: HEX.navy, legendFontSize: 13,
    showValue: true, dataLabelPosition: "outEnd", dataLabelFormatCode: "0.00", dataLabelColor: HEX.navy, dataLabelFontSize: 12,
    catAxisLabelColor: HEX.navy, catAxisLabelFontSize: 12, valAxisLabelColor: HEX.grey, valAxisLabelFontSize: 12,
    valAxisMinVal: 0, valAxisMaxVal: 1.1, valAxisMajorUnit: 0.25,
    valGridLine: { color: "DDE5E8", size: 0.75 }, catGridLine: { style: "none" },
    showTitle: true, title: "F1 từng lớp, 141 phiên Kaggle", titleFontSize: 16, titleColor: HEX.navy,
  }, chartFont));
  stat(s, 9.0, 1.8, 3.7, "28/45", "phiên bot bị đoán malware_delivery ở v1 (18/45 ở v2)", HEX.red);
  stat(s, 9.0, 4.0, 3.7, "7/24", "phiên họ Mirai đã dạy được nhận đúng ở v2", HEX.amber);
}

/* 6. Latency */
{
  const s = content("Chi phí của hook là vài mili-giây; trễ lớn là do chủ ý",
    "Đo phía kẻ tấn công, 673 lệnh mỗi đợt. p50 tăng từ 4,0 ms lên 6,95 ms, khớp với RTT tới sidecar 3,35 ms. Suy luận offline chỉ 1,19 ms. p95 và p99 của bản thích ứng khoảng 1509 ms vì 40 phiên tarpit_delay, đó là trễ 1,5 s chủ ý, không phải chi phí hệ thống. Lưu ý: đo trong mạng host-only nên chỉ phản ánh chi phí xử lý. Bản đầu chưa tắt Nagle làm human_typing lên 50 ms; bật TCP_NODELAY đưa về 7 ms.");
  stat(s, 0.6, 1.8, 2.9, "4,0 → 6,95", "ms, p50 mỗi lệnh: Cowrie tĩnh → thích ứng", HEX.teal, 30);
  stat(s, 3.7, 1.8, 2.9, "3,35 ms", "p50 RTT tới sidecar, khớp phần tăng ở p50", HEX.teal);
  stat(s, 6.8, 1.8, 2.9, "1,19 ms", "p50 suy luận (parse + phân loại + chính sách), offline", HEX.teal);
  stat(s, 9.9, 1.8, 2.8, "1509 ms", "p95 thích ứng: do 40 phiên tarpit_delay (1,5 s) chủ ý", HEX.amber);
  card(s, 0.6, 4.3, 12.1, 2.3, HEX.pale, "note card");
  tb(s, "Điều cần nhớ", { x: 0.9, y: 4.5, w: 11.5, h: 0.4, fontSize: 20, bold: true, fontFace: "Cambria" });
  tb(s, [
    { text: "Tắt thuật toán Nagle (TCP_NODELAY) đưa độ trễ kịch bản human_typing từ khoảng 50 ms về khoảng 7 ms.", options: { bullet: true, breakLine: true } },
    { text: "Đo trong mạng host-only nên chỉ phản ánh chi phí xử lý, chưa có độ trễ mạng thực tế.", options: { bullet: true } },
  ], { x: 0.9, y: 5.0, w: 11.5, h: 1.4, fontSize: 16, color: HEX.ink, paraSpaceAfter: 8 });
}

/* 7. Analyst utility + lesson */
{
  const s = content("Analyst Utility: giữ nguyên IoC, giảm khối lượng xem tay",
    "Bốn chỉ số trên 200 phiên mỗi bên. Bản thích ứng không làm mất IoC (292) hay kỹ thuật MITRE (11) và không tăng ba chỉ số đầu vì mock_rich_output và tarpit không được các chỉ số này đo trực tiếp. Phiên cần xem lại giảm 200 xuống 160. Bài học thiết kế: lần chạy đầu cắt 124/200 phiên ở lệnh đầu vì mọi kịch bản đều giống recon_scan, làm MITRE giảm 11 xuống 7. Sửa bằng guard chỉ cho early_terminate từ lệnh thứ 3. Kết quả giống nhau ở 3 seed 42, 43, 44.");
  const hdr = (t) => ({ text: t, options: { bold: true, color: "FFFFFF", fill: { color: HEX.navy }, fontSize: 14 } });
  const cell = (t, o) => ({ text: t, options: Object.assign({ fontSize: 14, color: HEX.navy }, o || {}) });
  s.addTable([
    [hdr("Chỉ số (200 phiên)"), hdr("Tĩnh"), hdr("Thích ứng"), hdr("Chênh")],
    [cell("Thời lượng phiên TB (s)"), cell("4,567"), cell("4,579"), cell("+0,012")],
    [cell("Lệnh hợp lệ TB / phiên"), cell("6,112"), cell("6,112"), cell("0")],
    [cell("IoC duy nhất"), cell("292"), cell("292"), cell("0")],
    [cell("Kỹ thuật MITRE"), cell("11"), cell("11"), cell("0")],
    [cell("Phiên cần xem lại", { bold: true }), cell("200", { bold: true }), cell("160", { bold: true }), cell("−40", { bold: true, color: HEX.teal })],
  ], { x: 0.6, y: 1.7, w: 7.2, colW: [3.3, 1.2, 1.5, 1.2], rowH: 0.55, border: { type: "solid", color: "DDE5E8", pt: 1 }, fill: { color: "FFFFFF" }, valign: "middle", fontFace: "Calibri", margin: [0, 0.1, 0, 0.1] });
  tb(s, "Kết quả giống nhau ở 3 seed (42, 43, 44).", { x: 0.6, y: 5.2, w: 7.2, h: 0.4, fontSize: 14, color: HEX.grey });
  card(s, 8.2, 1.7, 4.5, 4.9, HEX.pale, "lesson card");
  tb(s, "Bài học thiết kế", { x: 8.5, y: 1.9, w: 3.9, h: 0.4, fontSize: 20, bold: true, fontFace: "Cambria" });
  tb(s, "124/200", { x: 8.5, y: 2.4, w: 3.9, h: 0.8, fontSize: 40, bold: true, fontFace: "Cambria", color: HEX.red, valign: "middle" });
  tb(s, "phiên bị early_terminate ở lệnh đầu vì mọi kịch bản đều giống recon_scan; MITRE giảm 11 → 7.", { x: 8.5, y: 3.25, w: 3.9, h: 1.1, fontSize: 15, color: HEX.ink });
  tb(s, [
    { text: "Sửa: ", options: { bold: true, color: HEX.teal } },
    { text: "chỉ cho phép early_terminate từ lệnh thứ 3. Không còn mất IoC hay kỹ thuật MITRE." },
  ], { x: 8.5, y: 4.55, w: 3.9, h: 1.8, fontSize: 15, color: HEX.ink });
}

/* 8. Demo */
{
  const s = content("Demo trực tiếp: một kẻ tấn công, ba hành vi",
    "Kịch bản nói chi tiết ở docs/demo_script_and_limitations.md. Kết quả lần chạy kiểm tra gần nhất trên VM thật: Màn 1 lệnh thứ 3 free -m bị tarpit +1523 ms, từ lệnh 4 chuyển human_interactive. Màn 2 mock_rich_output từ lệnh pwd. Màn 3 wget nhận malware_delivery 0,59, hành động static_default là chủ ý của chính sách. Có video dự phòng nếu live lỗi.");
  const rows = [
    ["1", "Bot", "automated_bot (0,61)", "tarpit_delay, +1523 ms, một lần", HEX.red],
    ["2", "Người gõ tay", "human_interactive (tới 0,93)", "mock_rich_output từ lệnh thứ 4", HEX.teal],
    ["3", "Tải tệp", "malware_delivery (0,59 → 0,95)", "static_default (chủ ý: thu mẫu)", HEX.amber],
  ];
  rows.forEach(([num, who, cls, act, col], i) => {
    const y = 1.8 + i * 1.5;
    card(s, 0.6, y, 12.1, 1.3, HEX.pale, "demo row");
    s.addShape(pres.ShapeType.ellipse, { x: 0.9, y: y + 0.3, w: 0.7, h: 0.7, fill: { color: col }, line: { type: "none" }, objectName: "act number" });
    tb(s, num, { x: 0.9, y: y + 0.3, w: 0.7, h: 0.7, fontSize: 24, bold: true, fontFace: "Cambria", color: col === HEX.amber ? HEX.navy : "FFFFFF", align: "center", valign: "middle" });
    tb(s, who, { x: 1.9, y: y + 0.2, w: 2.6, h: 0.9, fontSize: 22, bold: true, fontFace: "Cambria", valign: "middle" });
    tb(s, [
      { text: cls, options: { breakLine: true, bold: true } },
      { text: act, options: { color: HEX.ink } },
    ], { x: 4.6, y: y + 0.2, w: 7.9, h: 0.9, fontSize: 16, valign: "middle" });
  });
  tb(s, "Cửa sổ trái: quyết định của sidecar theo từng lệnh. Cửa sổ phải: kẻ tấn công giả lập.", { x: 0.6, y: 6.4, w: 12.1, h: 0.4, fontSize: 14, color: HEX.grey });
}

/* 9. Limitation 1: feedback loop */
{
  const s = content("Hạn chế 1: tarpit làm nhiễu chính tín hiệu nó dựa vào",
    "Phát hiện từ demo thật. Bot bị tarpit đúng một lần, +1509 ms. Độ trễ làm giãn nhịp giữa các lệnh; nhịp là đặc trưng của bộ phân loại nên phiên chuyển sang human_interactive và tarpit không còn được áp dụng. Nguyên nhân gốc: chính sách stateless, không nhớ đã nhận bot. Không sửa vì sẽ lệch số liệu chương 5 đã đóng băng; ghi là hướng phát triển. Nói đây là một kết quả có giá trị: số liệu offline không lộ ra lỗi này.");
  const steps = [
    ["1", "Nhận bot", "automated_bot (0,61) ở lệnh 3", HEX.red],
    ["2", "Tarpit", "+1509 ms cho đúng một lệnh", HEX.amber],
    ["3", "Nhịp giãn", "đặc trưng thời gian trông như người", HEX.teal],
    ["4", "Nhận người", "human_interactive (0,92), hết tarpit", HEX.navy],
  ];
  steps.forEach(([num, h, d, col], i) => {
    const x = 0.6 + i * 3.15;
    s.addShape(pres.ShapeType.roundRect, { x, y: 1.8, w: 2.75, h: 2.1, fill: { color: col }, line: { type: "none" }, rectRadius: 0.08, objectName: "loop step" });
    const dark = col === HEX.amber;
    tb(s, num + "  " + h, { x: x + 0.2, y: 1.95, w: 2.35, h: 0.55, fontSize: 20, bold: true, fontFace: "Cambria", color: dark ? HEX.navy : "FFFFFF" });
    tb(s, d, { x: x + 0.2, y: 2.6, w: 2.35, h: 1.1, fontSize: 15, color: dark ? HEX.navy : "E6EEF1" });
    if (i < 3) s.addText("→", { isTextBox: true, x: x + 2.72, y: 2.55, w: 0.45, h: 0.6, fontSize: 26, bold: true, color: HEX.grey, align: "center", margin: 0 });
  });
  card(s, 0.6, 4.4, 5.9, 2.2, HEX.pale, "cause card");
  tb(s, "Nguyên nhân", { x: 0.9, y: 4.55, w: 5.3, h: 0.4, fontSize: 18, bold: true, fontFace: "Cambria", color: HEX.red });
  tb(s, "Chính sách stateless: mỗi quyết định chỉ dựa vào dự đoán hiện tại, không nhớ phiên đã bị nhận là bot. Hành động của hệ thống làm nhiễu quan sát của chính nó.", { x: 0.9, y: 5.0, w: 5.3, h: 1.5, fontSize: 15, color: HEX.ink });
  card(s, 6.8, 4.4, 5.9, 2.2, HEX.pale, "fix card");
  tb(s, "Hướng sửa (chưa áp dụng)", { x: 7.1, y: 4.55, w: 5.3, h: 0.4, fontSize: 18, bold: true, fontFace: "Cambria", color: HEX.teal });
  tb(s, "Giữ trạng thái đã nhận bot trong phiên, hoặc tính đặc trưng thời gian từ nhịp trước khi can thiệp. Giữ nguyên bản stateless để không lệch số liệu chương 5.", { x: 7.1, y: 5.0, w: 5.3, h: 1.5, fontSize: 15, color: HEX.ink });
}

/* 10. Limitations 2 */
{
  const s = content("Hạn chế 2: dữ liệu, nhịp thời gian và phạm vi",
    "Các hạn chế còn lại. Dữ liệu lab tự sinh nên điểm nội bộ lạc quan. Mô hình học theo phân phối thời gian của lab (time-scale 0,2) nên nhịp người chậm 1,5 đến 4,5 s bị đoán thành llm_agent. Phiên ngắn cần guard. Nhãn Kaggle do một người gán, chưa được nhóm kiểm lại. Chỉ 3 seed, chưa đủ khoảng tin cậy. Chưa thử trước kẻ tấn công thật. Cách chọn 141 phiên Kaggle: tập gốc 518 192 phiên rất lặp (282k phiên recon chỉ có 27 chuỗi lệnh), nên script sample_for_review.py chia theo nhãn gợi ý của bộ luật rồi lấy luân phiên qua các chuỗi lệnh khác nhau, 30 phiên mỗi nhóm cho 4 nhóm, 1 phiên human_interactive (cả tập chỉ có 1), cộng 20 phiên ngẫu nhiên đều: 120 + 1 + 20 = 141. Mẫu đa dạng nhưng không đại diện tỉ lệ Internet; nhãn hiện do một người gán, chưa được nhóm kiểm lại.");
  const items = [
    ["Dữ liệu lab tự sinh", "Test nội bộ 86 phiên, macro-F1 0,983 là điểm bão hòa; không phải hiệu năng trước kẻ tấn công thật."],
    ["Nhạy với nhịp thời gian", "Mô hình học theo nhịp lab (time-scale 0,2); nhịp người chậm 1,5 đến 4,5 s bị đoán thành llm_agent."],
    ["Phiên ngắn", "1 đến 2 lệnh đầu thường bị đoán recon_scan, nên cần guard early_terminate từ lệnh thứ 3."],
    ["Nhãn và số seed", "Nhãn Kaggle do một người gán, chưa được nhóm kiểm lại; 3 seed chưa đủ khoảng tin cậy."],
    ["Phạm vi an toàn", "Chỉ trong mạng host-only với tệp giả; chưa thử trước kẻ tấn công thật. Bandit mới chạy trong mô phỏng, chưa vào sandbox."],
    ["Mẫu Kaggle chỉ 141 phiên", "Lấy luân phiên theo chuỗi lệnh khác nhau (4 nhóm × 30 + 1 + 20 ngẫu nhiên), không theo tỉ lệ thật; chỉ 1 phiên human_interactive."],
  ];
  items.forEach(([h, d], i) => {
    const col = i % 2, row = Math.floor(i / 2);
    const x = 0.6 + col * 6.15, y = 1.7 + row * 1.7;
    card(s, x, y, 5.95, 1.5, HEX.pale, "limit card");
    tb(s, h, { x: x + 0.25, y: y + 0.15, w: 5.45, h: 0.4, fontSize: 18, bold: true, fontFace: "Cambria", color: HEX.teal });
    tb(s, d, { x: x + 0.25, y: y + 0.6, w: 5.45, h: 0.85, fontSize: 14, color: HEX.ink });
  });
}

/* 11. Conclusion */
{
  const s = pres.addSlide({ masterName: "TITLE_DARK" });
  s.addText("Kết luận", { placeholder: "title" });
  s.addText([
    { text: "Phân loại 6 lớp + chính sách luật chạy được trên Cowrie thật với chi phí p50 khoảng 3 ms.", options: { bullet: true, breakLine: true } },
    { text: "Không mất IoC hay kỹ thuật MITRE; phiên cần xem tay giảm 200 → 160.", options: { bullet: true, breakLine: true } },
    { text: "Hạn chế chính: log thật còn khó (macro-F1 0,48) và vòng lặp phản hồi của tarpit.", options: { bullet: true, breakLine: true } },
    { text: "Hướng tiếp: chính sách có trạng thái theo phiên, thêm dữ liệu thật có nhãn nhóm kiểm.", options: { bullet: true } },
  ], { placeholder: "body", paraSpaceAfter: 10 });
  s.addShape(pres.ShapeType.ellipse, { x: 10.9, y: 0.7, w: 1.6, h: 1.6, fill: { color: HEX.amber }, line: { type: "none" }, objectName: "motif" });
  s.addNotes("Chốt: hệ thống chạy được, chi phí thấp, không mất giá trị tình báo, và demo phát hiện một hạn chế thật. Mời câu hỏi. Câu hỏi dự kiến xem docs/demo_script_and_limitations.md.");
}

(async () => {
  const out = process.argv[2];
  await pres.writeFile({ fileName: out });
  await applyTheme(out, THEME);
  console.log("wrote", out);
})();
