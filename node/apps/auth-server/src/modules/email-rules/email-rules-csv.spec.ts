import { CSV_COLUMNS, csvCell, parseCsv, readRuleTable, toCsv } from "./email-rules-csv";

describe("csv de reglas de email", () => {
  it.each(["=1+1", "+cmd", "-2", "@SUM(A1)", "\tx", "\rx"])(
    "prefija con ' la celda %j (inyección de fórmulas)",
    (v) => {
      expect(csvCell(v).replaceAll('"', "").startsWith("'")).toBe(true);
    },
  );

  it("no toca celdas normales y entrecomilla comas, comillas y saltos", () => {
    expect(csvCell("example.com")).toBe("example.com");
    expect(csvCell('a,"b"')).toBe('"a,""b"""');
    expect(csvCell("l1\nl2")).toBe('"l1\nl2"');
    expect(csvCell(null)).toBe("");
    expect(csvCell(5)).toBe("5");
  });

  it("ida y vuelta: lo exportado con prefijo se importa sin él", () => {
    const text = toCsv([
      ["target", "operator", "pattern", "effect", "description"],
      ["email", "glob", "=cmd|' /C calc'!A0", "deny", "-nota, con coma"],
    ]);
    const table = readRuleTable(text);
    expect(table.ok).toBe(true);
    if (!table.ok) return;
    expect(table.rows[0]?.cells.pattern).toBe("=cmd|' /C calc'!A0");
    expect(table.rows[0]?.cells.description).toBe("-nota, con coma");
    expect(table.rows[0]?.line).toBe(2);
  });

  it("parsea CRLF, BOM, comillas escapadas y salta líneas en blanco", () => {
    const parsed = parseCsv('﻿a,b\r\n\r\n"x""y","1,2"\r\n');
    expect(parsed).toEqual({
      ok: true,
      rows: [
        ["a", "b"],
        ['x"y', "1,2"],
      ],
    });
  });

  it("rechaza comillas sin cerrar, exceso de tamaño y de filas", () => {
    expect(parseCsv('a,"b')).toEqual({ ok: false, problem: "unterminated_quote" });
    expect(parseCsv("x".repeat(1_048_577))).toEqual({ ok: false, problem: "too_large" });
    const many = `target,operator,pattern,effect\n${"domain,equals,a.example,allow\n".repeat(5001)}`;
    expect(readRuleTable(many)).toEqual({ ok: false, problem: "too_many_rows" });
  });

  it("exige el encabezado con las columnas obligatorias", () => {
    expect(readRuleTable("a,b\n1,2")).toEqual({ ok: false, problem: "bad_header" });
    expect(readRuleTable("target,operator,pattern\nx")).toEqual({
      ok: false,
      problem: "bad_header",
    });
    expect(readRuleTable("")).toEqual({ ok: false, problem: "empty" });
  });

  it("la columna reason es la última y es opcional al importar", () => {
    expect(CSV_COLUMNS.at(-1)).toBe("reason");
    const sin = readRuleTable("target,operator,pattern,effect\ndomain,equals,example.com,allow\n");
    expect(sin.ok && sin.rows[0]?.cells.reason).toBeFalsy();
    const con = readRuleTable(
      'target,operator,pattern,effect,reason\ndomain,equals,example.com,allow,"convenio, 2026"\n',
    );
    expect(con.ok && con.rows[0]?.cells.reason).toBe("convenio, 2026");
  });
});
