import { describe, expect, it } from "vitest";
import { collectPages, csvCell, csvFilename, CSV_BOM, MAX_EXPORT_ROWS, toCsv } from "./csv";

describe("csvCell: inyección de fórmulas y comillas", () => {
  it.each(["=1+1", "+cmd|' /C calc'!A0", "-2+3", "@SUM(A1)", "\tx", "\rx"])(
    "neutraliza %j anteponiendo una comilla simple",
    (value) => {
      expect(csvCell(value).replaceAll('"', "").startsWith("'")).toBe(true);
    },
  );

  it("no toca el texto normal y entrecomilla lo que lo necesita", () => {
    expect(csvCell("ana@example.com")).toBe("ana@example.com");
    expect(csvCell('a,"b"')).toBe('"a,""b"""');
    expect(csvCell("l1\nl2")).toBe('"l1\nl2"');
    expect(csvCell("a-b")).toBe("a-b"); // el guion solo importa al inicio
    expect(csvCell(null)).toBe("");
    expect(csvCell(undefined)).toBe("");
    expect(csvCell(0)).toBe("0");
    expect(csvCell(false)).toBe("false");
  });
});

describe("toCsv", () => {
  it("empieza con BOM UTF-8, usa CRLF y protege encabezados y celdas", () => {
    const csv = toCsv(
      [
        { header: "Correo", value: (r: { e: string; n: string | null }) => r.e },
        { header: "=Nombre", value: (r) => r.n },
      ],
      [
        { e: "ñandú@example.com", n: '=HYPERLINK("http://x")' },
        { e: "b@example.com", n: null },
      ],
    );
    expect(csv.startsWith(CSV_BOM)).toBe(true);
    const lines = csv.slice(1).split("\r\n");
    expect(lines[0]).toBe("Correo,'=Nombre");
    expect(lines[1]).toBe(`ñandú@example.com,"'=HYPERLINK(""http://x"")"`);
    expect(lines[2]).toBe("b@example.com,");
    expect(lines[3]).toBe("");
  });
});

describe("collectPages", () => {
  const pages = (sizes: readonly number[]) => {
    const calls: (string | undefined)[] = [];
    let n = 0;
    return {
      calls,
      load: (cursor: string | undefined) => {
        calls.push(cursor);
        const size = sizes[calls.length - 1] ?? 0;
        const items = Array.from({ length: size }, () => (n += 1));
        return Promise.resolve({
          items,
          nextCursor: calls.length < sizes.length ? `c${String(calls.length)}` : null,
        });
      },
    };
  };

  it("itera todas las páginas con el cursor del servidor", async () => {
    const p = pages([2, 2, 1]);
    const out = await collectPages(p.load);
    expect(out).toEqual({ rows: [1, 2, 3, 4, 5], truncated: false });
    expect(p.calls).toEqual([undefined, "c1", "c2"]);
  });

  it("corta en el tope y avisa que se truncó (sin pedir más páginas)", async () => {
    const p = pages([2, 2, 2]);
    const out = await collectPages(p.load, 3);
    expect(out.rows).toEqual([1, 2, 3]);
    expect(out.truncated).toBe(true);
    expect(p.calls).toHaveLength(2);
  });

  it("justo en el tope y sin más páginas NO es truncado", async () => {
    const out = await collectPages(pages([3]).load, 3);
    expect(out).toEqual({ rows: [1, 2, 3], truncated: false });
  });

  it("justo en el tope con más páginas: truncado", async () => {
    const out = await collectPages(pages([3, 1]).load, 3);
    expect(out.truncated).toBe(true);
    expect(out.rows).toHaveLength(3);
  });

  it("el tope por defecto es de 10.000 filas", () => {
    expect(MAX_EXPORT_ROWS).toBe(10_000);
  });
});

describe("csvFilename", () => {
  it("lleva la fecha y no deja pasar caracteres raros", () => {
    expect(csvFilename("users", new Date("2026-03-04T05:06:07Z"))).toBe("users-2026-03-04.csv");
    expect(csvFilename("../x y", new Date("2026-03-04T00:00:00Z"))).toBe("---x-y-2026-03-04.csv");
  });
});

describe("collectPages: respeta el rate limit del servidor", () => {
  it("ante un 429 espera con retroceso y reintenta la misma página", async () => {
    const { ApiError } = await import("../api/http");
    const waits: number[] = [];
    let calls = 0;
    const load = (cursor: string | undefined) => {
      calls += 1;
      if (calls <= 2) return Promise.reject(new ApiError(429));
      return Promise.resolve({ items: [cursor ?? "p1"], nextCursor: null });
    };
    const out = await collectPages(load, 10, [5, 10, 20], (ms) => {
      waits.push(ms);
      return Promise.resolve();
    });
    expect(out.rows).toEqual(["p1"]);
    expect(waits).toEqual([5, 10]);
  });

  it("agotados los reintentos, o con otro error, propaga el error", async () => {
    const { ApiError } = await import("../api/http");
    const sleep = () => Promise.resolve();
    await expect(
      collectPages(() => Promise.reject(new ApiError(429)), 10, [1], sleep),
    ).rejects.toMatchObject({ status: 429 });
    await expect(
      collectPages(() => Promise.reject(new ApiError(500)), 10, [1, 1], sleep),
    ).rejects.toMatchObject({ status: 500 });
  });
});
