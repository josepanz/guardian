import { ipInAnyCidr, ipInCidr } from "./cidr";

describe("ipInCidr", () => {
  it("IPv4 dentro y fuera del rango", () => {
    expect(ipInCidr("10.1.2.3", "10.0.0.0/8")).toBe(true);
    expect(ipInCidr("11.1.2.3", "10.0.0.0/8")).toBe(false);
    expect(ipInCidr("192.0.2.7", "192.0.2.7")).toBe(true);
    expect(ipInCidr("192.0.2.8", "192.0.2.7/32")).toBe(false);
  });

  it("IPv6 e IPv4 mapeada", () => {
    expect(ipInCidr("2001:db8::1", "2001:db8::/32")).toBe(true);
    expect(ipInCidr("2001:db9::1", "2001:db8::/32")).toBe(false);
    expect(ipInCidr("::ffff:10.0.0.9", "10.0.0.0/24")).toBe(true);
  });

  it("entradas mal formadas nunca coinciden (fallo cerrado)", () => {
    expect(ipInCidr("no-es-ip", "10.0.0.0/8")).toBe(false);
    expect(ipInCidr("10.0.0.1", "10.0.0.0/99")).toBe(false);
    expect(ipInCidr("10.0.0.1", "10.0.0.0/8/1")).toBe(false);
    expect(ipInCidr("10.0.0.1", "2001:db8::/32")).toBe(false);
    expect(ipInAnyCidr(undefined, ["0.0.0.0/0"])).toBe(false);
    expect(ipInAnyCidr("10.0.0.1", [])).toBe(false);
  });
});
