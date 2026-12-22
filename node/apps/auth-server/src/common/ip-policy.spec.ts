import { describe, expect, it } from "vitest";
import {
  isAddressAllowed,
  isDestinationShapeAllowed,
  isForbiddenHostname,
  isPublicAddress,
  parseCidr,
  parseCidrs,
} from "./ip-policy";

const BLOCKED = [
  // IPv4: bordes de cada rango bloqueado
  "0.0.0.0",
  "0.255.255.255",
  "10.0.0.0",
  "10.255.255.255",
  "100.64.0.0",
  "100.127.255.255",
  "127.0.0.1",
  "127.255.255.255",
  "169.254.0.0",
  "169.254.169.254",
  "169.254.255.255",
  "172.16.0.0",
  "172.31.255.255",
  "192.0.0.0",
  "192.0.0.255",
  "192.0.2.0",
  "192.0.2.255",
  "192.168.0.0",
  "192.168.255.255",
  "198.18.0.0",
  "198.19.255.255",
  "198.51.100.0",
  "198.51.100.255",
  "203.0.113.0",
  "203.0.113.255",
  "224.0.0.0",
  "239.255.255.255",
  "240.0.0.0",
  "255.255.255.255",
  // IPv6
  "::",
  "::1",
  "fe80::1",
  "febf::1",
  "fc00::1",
  "fdff::1",
  "ff02::1",
  "2001:db8::1",
  "2001:db8:ffff::1",
  "2001:0:4136:e378:8000:63bf:3fff:fdd2",
  "2001:2::1",
  "100::1",
  "64:ff9b:1::1",
  "fec0::1",
  // mapeadas / compatibles / NAT64 / 6to4 con IPv4 no pública
  "::ffff:127.0.0.1",
  "::ffff:7f00:1",
  "::ffff:10.1.2.3",
  "::ffff:169.254.169.254",
  "::127.0.0.1",
  "64:ff9b::7f00:1",
  "64:ff9b::a9fe:a9fe",
  "2002:7f00:1::1",
  "2002:a9fe:a9fe::",
  "2002:c0a8:101::1",
  // fuera de 2000::/3 (no asignado)
  "4000::1",
  "8000::1",
];

const PUBLIC = [
  "1.1.1.1",
  "8.8.8.8",
  "9.255.255.255",
  "11.0.0.0",
  "100.63.255.255",
  "100.128.0.0",
  "126.255.255.255",
  "128.0.0.0",
  "169.253.255.255",
  "169.255.0.0",
  "172.15.255.255",
  "172.32.0.0",
  "192.0.1.0",
  "192.167.255.255",
  "192.169.0.0",
  "198.17.255.255",
  "198.20.0.0",
  "198.51.99.255",
  "198.51.101.0",
  "203.0.112.255",
  "203.0.114.0",
  "223.255.255.255",
  "2606:4700:4700::1111",
  "2001:4860:4860::8888",
  "2001:db9::1",
  "3fff::1",
  "::ffff:8.8.8.8",
  "64:ff9b::808:808",
  "2002:808:808::1",
];

describe("isPublicAddress", () => {
  it.each(BLOCKED)("bloquea %s", (ip) => {
    expect(isPublicAddress(ip)).toBe(false);
  });
  it.each(PUBLIC)("permite %s", (ip) => {
    expect(isPublicAddress(ip)).toBe(true);
  });
  it.each(["", "abc", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.04", "fe80::1%eth0", "1::2::3"])(
    "lo que no es una IP válida no sale (%s)",
    (ip) => {
      expect(isPublicAddress(ip)).toBe(false);
    },
  );
});

describe("literales IP raros en la URL (new URL normaliza a decimal con puntos)", () => {
  const allowed = (raw: string): boolean => isDestinationShapeAllowed(new URL(raw), []);
  it.each([
    "http://2130706433/",
    "http://0x7f.1/",
    "http://0x7f000001/",
    "http://017700000001/",
    "http://127.1/",
    "http://0177.0.0.1/",
    "http://[::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://[::ffff:7f00:1]/",
    "http://169.254.169.254/latest/meta-data",
    "http://3232235777/",
    "https://10.0.0.1:8443/hook",
    "http://[fd00::1]/",
  ])("rechaza %s", (raw) => {
    expect(allowed(raw)).toBe(false);
  });
  it("permite IP pública y host normal", () => {
    expect(allowed("https://8.8.8.8/")).toBe(true);
    expect(allowed("https://hooks.example.com/x")).toBe(true);
    expect(allowed("https://[2606:4700:4700::1111]/")).toBe(true);
  });
});

describe("nombres prohibidos", () => {
  it.each([
    "localhost",
    "LOCALHOST",
    "localhost.",
    "app.localhost",
    "metadata.google.internal",
    "db.internal",
    "printer.local",
    "x.localdomain",
    "router.lan",
    "a.home.arpa",
    "metadata",
  ])("%s", (h) => {
    expect(isForbiddenHostname(h)).toBe(true);
  });
  it("hosts públicos no", () => {
    expect(isForbiddenHostname("example.com")).toBe(false);
    expect(isForbiddenHostname("internal.example.com")).toBe(false);
  });
  it("localhost solo se permite si el operador habilitó el loopback", () => {
    const url = new URL("http://localhost:8080/");
    expect(isDestinationShapeAllowed(url, [])).toBe(false);
    expect(isDestinationShapeAllowed(url, parseCidrs(["127.0.0.0/8"]))).toBe(true);
    const meta = new URL("https://metadata.google.internal/");
    expect(isDestinationShapeAllowed(meta, parseCidrs(["0.0.0.0/0", "::/0"]))).toBe(false);
  });
});

describe("OUTBOUND_ALLOW_PRIVATE_CIDRS", () => {
  const allow = parseCidrs(["10.0.0.0/8", "::1/128", "192.168.1.5"]);
  it("habilita solo lo que cubre", () => {
    expect(isAddressAllowed("10.1.2.3", allow)).toBe(true);
    expect(isAddressAllowed("::1", allow)).toBe(true);
    expect(isAddressAllowed("192.168.1.5", allow)).toBe(true);
    expect(isAddressAllowed("192.168.1.6", allow)).toBe(false);
    expect(isAddressAllowed("127.0.0.1", allow)).toBe(false);
    expect(isAddressAllowed("169.254.169.254", allow)).toBe(false);
  });
  it("una IPv4 mapeada se evalúa por su IPv4", () => {
    expect(isAddressAllowed("::ffff:10.1.2.3", allow)).toBe(true);
    expect(isAddressAllowed("::ffff:172.16.0.1", allow)).toBe(false);
  });
  it("CIDR inválidos se rechazan", () => {
    for (const bad of ["10.0.0.0/33", "::/129", "foo", "10.0.0.0/8/1", "10.0.0.0/x", "1.2.3/8"]) {
      expect(() => parseCidr(bad), bad).toThrow();
    }
  });
});
