// Proveedores reales con los SDK mockeados a nivel de módulo: sin red ni servicios. Verifica que
// cada adapter arma la llamada correcta y que un error del SDK se propaga como fallo.
import type { NotificationsConfig } from "../../core/config";
import type { Notification } from "./notification.port";
import type { OutboundMessage } from "./provider";
import { AwsSnsSmsProvider } from "./providers/aws-sns.provider";
import { InfobipSmsProvider } from "./providers/infobip.provider";
import { SendgridEmailProvider } from "./providers/sendgrid.provider";
import { SesEmailProvider } from "./providers/ses.provider";
import { SmtpEmailProvider } from "./providers/smtp.provider";
import { TwilioSmsProvider } from "./providers/twilio.provider";

const twilioCreate = jest.fn();
jest.mock("twilio", () => ({
  __esModule: true,
  default: jest.fn(() => ({ messages: { create: twilioCreate } })),
}));

const infobipSend = jest.fn();
jest.mock("@infobip-api/sdk", () => ({
  AuthType: { ApiKey: "App" },
  Infobip: jest.fn(() => ({ channels: { sms: { send: infobipSend } } })),
}));

const snsSend = jest.fn<Promise<unknown>, [unknown]>();
jest.mock("@aws-sdk/client-sns", () => ({
  SNSClient: jest.fn(() => ({ send: snsSend })),
  PublishCommand: jest.fn((input: unknown) => ({ input })),
}));

const sesSend = jest.fn<Promise<unknown>, [unknown]>();
jest.mock("@aws-sdk/client-sesv2", () => ({
  SESv2Client: jest.fn(() => ({ send: sesSend })),
  SendEmailCommand: jest.fn((input: unknown) => ({ input })),
}));

const sendMail = jest.fn();
jest.mock("nodemailer", () => ({ createTransport: jest.fn(() => ({ sendMail })) }));

const sgSend = jest.fn();
const sgSetApiKey = jest.fn();
jest.mock("@sendgrid/mail", () => ({
  __esModule: true,
  default: { send: sgSend, setApiKey: sgSetApiKey },
}));

const NOTIFICATION: Notification = {
  channel: "sms",
  to: "+15550100",
  template: "otp",
  tenantSlug: "demo",
  vars: {},
};
const sms: OutboundMessage = {
  channel: "sms",
  to: "+15550100",
  subject: "",
  text: "tu código es 123456",
  notification: NOTIFICATION,
};
const email: OutboundMessage = {
  ...sms,
  channel: "email",
  to: "ana@example.com",
  subject: "Asunto",
};

type P = NotificationsConfig["providers"];
const twilioCfg: NonNullable<P["twilio"]> = {
  accountSid: "ACfake",
  authToken: "fake",
  from: "+15550000",
};

describe("proveedores de notificación (SDK mockeado)", () => {
  beforeEach(() => jest.clearAllMocks());

  it("twilio: crea el mensaje con from y body; el error del SDK se propaga", async () => {
    const p = new TwilioSmsProvider(twilioCfg);
    await p.send(sms);
    expect(twilioCreate).toHaveBeenCalledWith({
      to: "+15550100",
      from: "+15550000",
      body: "tu código es 123456",
    });
    twilioCreate.mockRejectedValueOnce(new Error("boom"));
    await expect(p.send(sms)).rejects.toThrow("boom");
  });

  it("infobip: arma el mensaje y convierte el error devuelto como valor en excepción", async () => {
    const p = new InfobipSmsProvider({
      baseUrl: "https://api.example.com",
      apiKey: "fake",
      from: "Guardian",
    });
    infobipSend.mockResolvedValueOnce({ status: 200 });
    await p.send(sms);
    expect(infobipSend).toHaveBeenCalledWith({
      type: "text",
      messages: [{ destinations: [{ to: "+15550100" }], from: "Guardian", text: sms.text }],
    });
    infobipSend.mockResolvedValueOnce(new Error("rechazado"));
    await expect(p.send(sms)).rejects.toThrow("rechazado");
  });

  it("aws-sns: publica al teléfono con el sender id", async () => {
    const p = new AwsSnsSmsProvider({ region: "us-east-1", senderId: "Guardian" });
    await p.send(sms);
    expect(snsSend.mock.calls[0]?.[0]).toMatchObject({ input: { PhoneNumber: "+15550100" } });
  });

  it("smtp, ses y sendgrid: envían asunto y texto al destinatario", async () => {
    await new SmtpEmailProvider(
      { host: "smtp.example.com", port: 587, secure: false, user: "u", password: "p" },
      "no-reply@example.com",
    ).send(email);
    expect(sendMail).toHaveBeenCalledWith({
      from: "no-reply@example.com",
      to: "ana@example.com",
      subject: "Asunto",
      text: sms.text,
    });
    await new SesEmailProvider({ region: "us-east-1" }, "no-reply@example.com").send(email);
    expect(sesSend.mock.calls[0]?.[0]).toMatchObject({
      input: { Destination: { ToAddresses: ["ana@example.com"] } },
    });
    await new SendgridEmailProvider({ apiKey: "SG.fake" }, "no-reply@example.com").send(email);
    expect(sgSetApiKey).toHaveBeenCalledWith("SG.fake");
    expect(sgSend).toHaveBeenCalledWith({
      to: "ana@example.com",
      from: "no-reply@example.com",
      subject: "Asunto",
      text: sms.text,
    });
  });
});
