// Atributos extensibles de la consola (oleada 22): lectura del formulario, borrador de la definición,
// CSV de personas (lector, inverso de la exportación, importación) y razones de validación en es/en/pt.
import { describe, expect, it } from "vitest";
import { attributeDefinition, type AttributeDefinition } from "../api/models";
import { makeTranslate } from "../i18n";
import {
  displayValue,
  fromFormText,
  inputName,
  labelOf,
  limitsOf,
  readAttributes,
  toFormText,
} from "./attribute-form";
import { csvToUserRows } from "./csv-import";
import { parseCsv, unescapeCell } from "./csv-parse";
import { EMPTY_DRAFT, bodyOf, draftOf, previewDef, previewable } from "./definition-draft";
import { csvCell } from "../export/csv";

const def = (over: Record<string, unknown>): AttributeDefinition => {
  const parsed = attributeDefinition({
    id: `d-${String(over.key)}`,
    entity: "user",
    label: { es: "Etiqueta", en: "Label", pt: "Rótulo" },
    type: "string",
    ...over,
  });
  if (parsed === undefined) throw new Error("definición inválida");
  return parsed;
};

const AREA = def({ key: "area", maxLength: 20 });
const EDAD = def({ key: "edad", type: "integer", min: 0, max: 130 });
const ACTIVO = def({ key: "activo", type: "boolean" });
const TAGS = def({ key: "tags", type: "string_list" });
const DOC = def({ key: "doc", pii: true });
const DEFS = [AREA, EDAD, ACTIVO, TAGS, DOC];

function form(values: Record<string, string>): FormData {
  const data = new FormData();
  for (const [k, v] of Object.entries(values)) data.set(inputName(k), v);
  return data;
}

describe("readAttributes", () => {
  it("alta: solo los campos con valor, con su tipo", () => {
    const out = readAttributes(
      DEFS,
      form({ area: " ventas ", edad: "33", activo: "true", tags: "a\n\n b ", doc: "" }),
      undefined,
    );
    expect(out).toEqual({ area: "ventas", edad: 33, activo: true, tags: ["a", "b"] });
  });

  it("edición: solo lo que cambió; vaciar un campo con valor manda null", () => {
    const current = { area: "ventas", edad: 33, tags: ["a"] };
    const out = readAttributes(
      DEFS,
      form({ area: "ventas", edad: "", activo: "", tags: "a\nb", doc: "" }),
      current,
    );
    expect(out).toEqual({ edad: null, tags: ["a", "b"] });
  });

  it("un texto que no sirve para el tipo viaja tal cual (el servidor responde la razón)", () => {
    expect(readAttributes(DEFS, form({ edad: "doce", activo: "quizá" }), undefined)).toEqual({
      edad: "doce",
      activo: "quizá",
    });
  });

  it("ignora campos que no están en el formulario", () => {
    expect(readAttributes(DEFS, new FormData(), { area: "x" })).toEqual({});
  });
});

describe("conversiones de texto", () => {
  it("fromFormText y toFormText son inversas para los tipos planos y las listas", () => {
    expect(fromFormText("integer", "5")).toEqual({ value: 5 });
    expect(fromFormText("number", "1.5")).toEqual({ value: 1.5 });
    expect(fromFormText("integer", "x")).toEqual({ invalid: true });
    expect(fromFormText("boolean", "false")).toEqual({ value: false });
    expect(fromFormText("string", "   ")).toBeUndefined();
    expect(fromFormText("string_list", "a\nb")).toEqual({ value: ["a", "b"] });
    expect(toFormText("string_list", ["a", "b"])).toBe("a\nb");
    expect(toFormText("boolean", true)).toBe("true");
    expect(toFormText("string", { a: 1 })).toBe("");
  });

  it("labelOf cae a español y a la clave; limitsOf resume los límites", () => {
    expect(labelOf(def({ key: "k", label: { es: "Área", en: "" } }), "en")).toBe("Área");
    expect(labelOf(def({ key: "k", label: {} }), "pt")).toBe("k");
    expect(limitsOf(EDAD)).toBe("≥ 0 · ≤ 130");
  });

  it("displayValue enmascara los datos personales", () => {
    const doc = DOC;
    expect(displayValue(doc, "123", true)).toBe("***");
    expect(displayValue(doc, "123", false)).toBe("123");
    expect(displayValue(TAGS, ["a", "b"], true)).toBe("a|b");
  });
});

describe("borrador de la definición", () => {
  const draft = {
    ...EMPTY_DRAFT,
    key: "cost_center",
    labelEs: "Centro",
    labelEn: "Center",
    labelPt: "Centro",
    maxLength: "10",
    pattern: "[A-Z]+",
    pii: true,
    claimName: "cc",
    claimScope: "profile",
  };

  it("crea con entidad, clave y tipo; solo manda los límites del tipo", () => {
    expect(bodyOf({ ...draft, min: "5" }, "user", "create")).toEqual({
      entity: "user",
      key: "cost_center",
      type: "string",
      label: { es: "Centro", en: "Center", pt: "Centro" },
      required: false,
      editableBy: "admin",
      pii: true,
      maxLength: 10,
      pattern: "[A-Z]+",
      claim: { name: "cc", scope: "profile" },
    });
  });

  it("edita sin los inmutables y manda null para lo vaciado", () => {
    const body = bodyOf(
      { ...draft, maxLength: "", claimName: "", claimScope: "" },
      "user",
      "update",
    );
    expect(body).not.toHaveProperty("key");
    expect(body).not.toHaveProperty("type");
    expect(body).not.toHaveProperty("entity");
    expect(body).toMatchObject({ maxLength: null, claim: null, min: null, options: [] });
  });

  it("el autoservicio solo existe para personas", () => {
    expect(bodyOf({ ...draft, editableBy: "self" }, "role", "create").editableBy).toBe("admin");
    expect(bodyOf({ ...draft, editableBy: "self" }, "user", "create").editableBy).toBe("self");
  });

  it("opciones de una lista y muestra; draftOf es el inverso", () => {
    const e = { ...draft, type: "enum" as const, options: "a\n b \n\nc" };
    expect(bodyOf(e, "user", "create").options).toEqual(["a", "b", "c"]);
    expect(previewable(EMPTY_DRAFT)).toBe(false);
    expect(previewable(draft)).toBe(true);
    const sample = previewDef(draft, "user");
    expect(draftOf(sample)).toEqual(draft);
  });
});

describe("CSV", () => {
  it("parseCsv: comillas, comas, saltos y BOM", () => {
    expect(parseCsv('﻿a,b\r\n"x,1","y ""q"""\n"l1\nl2",z\n')).toEqual([
      ["a", "b"],
      ["x,1", 'y "q"'],
      ["l1\nl2", "z"],
    ]);
    expect(parseCsv('a,"sin cerrar')).toBeUndefined();
    expect(parseCsv("a,,c")).toEqual([["a", "", "c"]]);
  });

  it("es el inverso de la exportación (fórmulas neutralizadas)", () => {
    for (const v of ["=1+1", "+x", "-y", "@z", "normal", 'con "comillas", y coma']) {
      const row = parseCsv(`${csvCell(v)}\r\n`);
      expect(unescapeCell(row?.[0]?.[0] ?? "")).toBe(v);
    }
  });

  it("csvToUserRows arma las filas con atributos tipados y roles", () => {
    const csv =
      "username,email,name,roles,emailVerified,attr.area,attr.edad,attr.tags\r\n" +
      "ana,ana@example.com,Ana,lector|editor,true,ventas,33,a|b\r\n" +
      "bob@example.com,,,,,,,\r\n";
    const out = csvToUserRows(csv, DEFS);
    expect(out).toEqual({
      rows: [
        {
          username: "ana",
          email: "ana@example.com",
          name: "Ana",
          roles: ["lector", "editor"],
          emailVerified: true,
          attributes: { area: "ventas", edad: 33, tags: ["a", "b"] },
        },
        { username: "bob@example.com" },
      ],
    });
  });

  it("rechaza encabezados repetidos o no declarados, filas de largo distinto y archivos vacíos", () => {
    expect(csvToUserRows("email,email\na,b", DEFS)).toEqual({ error: "header.duplicate" });
    expect(csvToUserRows("email,attr.nope\na,b", DEFS)).toEqual({ error: "header.unknown" });
    expect(csvToUserRows("name\na", DEFS)).toEqual({ error: "header.username" });
    expect(csvToUserRows("email,name\na", DEFS)).toEqual({ error: "row.length", line: 2 });
    expect(csvToUserRows("email\n", DEFS)).toEqual({ error: "empty" });
    expect(csvToUserRows('email\n"x', DEFS)).toEqual({ error: "format" });
  });

  it("un valor de texto con intento de fórmula viaja como texto plano (sin el apóstrofo de la exportación)", () => {
    const out = csvToUserRows(`email,attr.area\na@example.com,'=HYPERLINK("x")\n`, DEFS);
    expect(out).toMatchObject({ rows: [{ attributes: { area: '=HYPERLINK("x")' } }] });
  });
});

describe("i18n de las razones de atributos", () => {
  it.each(["es", "en", "pt"] as const)(
    "%s tiene texto para cada razón con la clave interpolada",
    (lang) => {
      const t = makeTranslate(lang);
      for (const r of [
        "unknown",
        "type",
        "required",
        "maxLength",
        "min",
        "max",
        "pattern",
        "option",
        "items",
        "readonly",
      ]) {
        const text = t(`reason.attr.${r}` as Parameters<typeof t>[0], { key: "campo_x" });
        expect(text).toContain("campo_x");
        expect(text).not.toContain("reason.attr");
      }
    },
  );
});
