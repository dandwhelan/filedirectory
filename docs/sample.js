"use strict";
// A made-up listing for the demo. No real people, companies or files.
window.JEB_SAMPLE = (() => {
  // A small fixed random sequence, so the demo is the same every time.
  let seed = 20260101;
  const chance = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };
  const pick = (list) => list[Math.floor(chance() * list.length)];
  const between = (a, b) => a + Math.floor(chance() * (b - a + 1));
  const first = ["Jane", "Oliver", "Amelia", "Harry", "Sophie", "Thomas", "Grace", "William", "Emily", "George", "Chloe", "Samuel"];
  const last = ["Example", "Sample", "Placeholder", "Madeup", "Testcase", "Pretend", "Mockup", "Specimen"];
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const fill = (text) => text.replace(/\{(\w+)\}/g, (_, k) => ({ f: () => pick(first), l: () => pick(last), n: () => between(1000, 9999), m: () => pick(months), v: () => between(1, 6), y: () => "" }[k] || (() => ""))());

  // folder, how many, first year, last year, [file name, sensitivity, likely type]...
  const PLAN = [
    ["HR\\Staff files\\{f} {l}", 420, 2009, 2026, ["Passport copy {f} {l}.pdf", 3, "Passport or travel identity"], ["Offer letter {l}.docx", 3, "HR and staff files"], ["Sick note {m}.pdf", 3, "Sickness and absence"], ["Driving licence {l}.jpg", 3, "UK driving licence"], ["Appraisal {m}.docx", 3, "HR and staff files"]],
    ["HR\\Recruitment", 160, 2015, 2026, ["CV {f} {l}.pdf", 3, "HR and staff files"], ["Interview notes {n}.docx", 3, "HR and staff files"]],
    ["Payroll\\Payslips", 380, 2012, 2026, ["Payslip {l} {m}.pdf", 3, "Pay, salaries and timesheets"], ["P60 {l}.pdf", 3, "UK payroll forms"]],
    ["Payroll\\Pensions", 70, 2013, 2025, ["Pension enrolment {l}.pdf", 3, "Pay, salaries and timesheets"]],
    ["Finance\\Invoices\\Scanned", 900, 2010, 2026, ["Invoice {n}.pdf", 1, "Invoice / billing records"], ["Purchase order {n}.pdf", 1, "Invoice / billing records"]],
    ["Finance\\Bank", 210, 2011, 2026, ["Bank statement {m} {n}.pdf", 2, "Bank and card records"], ["Direct debit {n}.csv", 2, "Bank and card records"]],
    ["Customers\\Accounts", 520, 2008, 2026, ["Customer {n}.xlsx", 2, "Customers and debtors"], ["Refund {l} {n}.docx", 2, "Customers and debtors"]],
    ["Customers\\Complaints", 90, 2016, 2026, ["Complaint {l} {n}.msg", 2, "Customers and debtors"]],
    ["Health and Safety", 110, 2012, 2026, ["Accident report {n}.pdf", 3, "Accidents and injuries"], ["Risk assessment {n}.docx", 0, ""]],
    ["Legal", 95, 2009, 2025, ["Settlement agreement {l}.pdf", 3, "Grievance, disciplinary, redundancy"], ["County court {n}.pdf", 3, "Debt recovery and court"]],
    ["Marketing\\Brochures", 290, 2014, 2026, ["Brochure issue {v} {n}.pdf", 0, ""], ["Banner {n}.png", 0, ""], ["Logo {n}.svg", 0, ""]],
    ["Projects\\Office move", 330, 2018, 2024, ["Floor plan {n}.pdf", 0, ""], ["Supplier quote {n}.pdf", 1, "Supplier and ledger records"]],
    ["IT\\Installers", 760, 2010, 2025, ["setup_{n}.exe", -1, ""], ["library{n}.dll", -1, ""]],
    ["IT\\Admin", 25, 2017, 2026, ["passwords {n}.xlsx", 3, "Credentials / secret tokens"], ["Network diagram {n}.vsdx", 0, ""]],
    ["Archive\\Old shared drive", 470, 2001, 2012, ["Scan{n}.tif", 0, ""], ["Letter {n}.doc", 0, ""], ["Supplier list {n}.xls", 1, "Supplier and ledger records"]],
    // Weak matches: a word in a folder further up that is about something else. The confidence bar is for these.
    ["Facilities\\Bank holiday cover\\Rotas", 50, 2016, 2026, ["Rota week {n}.png", 2, "Bank and card records"], ["Cover plan {n}.pptx", 2, "Bank and card records"]],
    ["Projects\\Passport to growth programme\\Slides", 60, 2019, 2025, ["Workshop {n}.pptx", 3, "Passport or travel identity"], ["Handout {n}.pdf", 3, "Passport or travel identity"]],
    ["Marketing\\Customer stories\\Photos", 60, 2015, 2026, ["Shoot {n}.jpg", 2, "Customers and debtors"]],
  ];
  const rows = [], cells = new Map(), used = new Set();
  for (const [folder, count, from, to, ...files] of PLAN) {
    for (let i = 0; i < count; i++) {
      const [name, severity, rule] = pick(files), year = to - Math.floor(chance() * chance() * (to - from + 1)), bytes = Math.round(2 ** (13 + chance() * 11));
      const dot = name.lastIndexOf("."), base = `D:\\Example Ltd\\${fill(folder)}\\${fill(name.slice(0, dot))}`;
      let path = base + name.slice(dot);
      for (let copy = 2; used.has(path); copy++) path = `${base} (${copy})${name.slice(dot)}`;
      used.add(path);
      // Nothing is newer than February 2026: a list cannot have files from after the day it was made.
      const month = between(1, 12);
      rows.push([path, bytes, `${year}-${String(year === 2026 ? 1 + (month % 2) : month).padStart(2, "0")}-${between(10, 28)} ${between(10, 17)}:${between(10, 59)}:00`]);
      const key = year + rule + severity, cell = cells.get(key) || [String(year), severity, rule, 0, 0, 0];
      cell[3]++; cell[4] += bytes;
      cells.set(key, cell);
    }
  }
  return {
    cells: [...cells.values()],
    file: () => new File(["FullName,Length,LastWriteTimeUtc\r\n" + rows.map((r) => `"${r[0]}",${r[1]},${r[2]}`).join("\r\n")], "Made-up example.csv", { type: "text/csv" }),
  };
})();
