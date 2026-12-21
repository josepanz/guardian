// Historial de entregas de un webhook: filtros por estado y evento, detalle del evento (el cuerpo que
// recibe el endpoint, como TEXTO: nunca la firma ni las cabeceras) y REENTREGAR (una entrega nueva del
// mismo evento: mismo id, el receptor deduplica). Todo texto del servidor se muestra como texto.
import { useState } from "react";
import { query, tenantPath } from "../api/http";
import {
  webhookDelivery,
  webhookDeliveryDetail,
  type Webhook,
  type WebhookDelivery,
} from "../api/models";
import { page } from "../api/parse";
import { InfoTip } from "../components/InfoTip";
import { ActionStatus, DataTable, Section, Select } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import type { MessageKey, Translate } from "../i18n";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { eventLabel } from "./WebhookEventPicker";

const STATUS_KEYS: Readonly<Record<string, MessageKey>> = {
  pending: "webhooks.st.pending",
  delivered: "webhooks.st.delivered",
  failed: "webhooks.st.failed",
  discarded: "webhooks.st.discarded",
};
const statusLabel = (t: Translate, s: string): string => {
  const key = STATUS_KEYS[s];
  return key === undefined ? s : t(key);
};

export function WebhookDeliveries(props: {
  readonly webhook: Webhook;
  /** Tipos de evento para el filtro (el catálogo y la prueba). */
  readonly eventTypes: readonly string[];
  readonly onClose: () => void;
}) {
  const { api, can, tenantId } = useSession();
  const { t, when } = useI18n();
  const w = props.webhook;
  const [status, setStatus] = useState("");
  const [type, setType] = useState("");
  const [shown, setShown] = useState<{ id: string; text: string } | undefined>(undefined);
  const action = useAction();
  const base = tenantPath(tenantId, `/webhooks/${encodeURIComponent(w.id)}`);
  const list = useList(
    (c) =>
      api.get(`${base}/deliveries${query({ cursor: c, status, type })}`, page(webhookDelivery)),
    `deliveries:${w.id}:${status}:${type}`,
  );

  async function showDetail(d: WebhookDelivery): Promise<void> {
    if (shown?.id === d.id) {
      setShown(undefined);
      return;
    }
    const ok = await action.run(async () => {
      const detail = await api.get(
        `${base}/deliveries/${encodeURIComponent(d.id)}`,
        webhookDeliveryDetail,
      );
      setShown({
        id: d.id,
        text:
          detail.payload === null
            ? t("webhooks.noPayload")
            : JSON.stringify(detail.payload, null, 2),
      });
    });
    if (!ok) setShown(undefined);
  }

  return (
    <Section title={t("webhooks.deliveriesOf", { name: w.name })}>
      <ActionStatus action={action} />
      <p className="gd-hint">{t("help.webhooks.deliveries")}</p>
      <Select
        label={t("webhooks.filterStatus")}
        value={status}
        onChange={(e) => {
          setStatus(e.target.value);
        }}
        options={[
          { value: "", label: t("webhooks.filterAll") },
          ...Object.keys(STATUS_KEYS).map((s) => ({ value: s, label: statusLabel(t, s) })),
        ]}
      />
      <Select
        label={t("webhooks.filterType")}
        value={type}
        onChange={(e) => {
          setType(e.target.value);
        }}
        options={[
          { value: "", label: t("webhooks.filterAll") },
          ...props.eventTypes.map((e) => ({ value: e, label: eventLabel(t, e) })),
        ]}
      />
      <DataTable
        caption={t("webhooks.deliveriesOf", { name: w.name })}
        list={list}
        rowKey={(d) => d.id}
        columns={[
          {
            header: t("webhooks.colEvent"),
            cell: (d) => (
              <>
                {eventLabel(t, d.type)} <code>{d.type}</code>
                {d.manual && <span className="gd-hint"> ({t("webhooks.manual")})</span>}
              </>
            ),
          },
          { header: t("webhooks.colStatus"), cell: (d) => statusLabel(t, d.status) },
          { header: t("webhooks.colAttempts"), cell: (d) => String(d.attempts) },
          {
            header: t("webhooks.colResult"),
            cell: (d) =>
              d.lastError === null && d.lastStatus === null
                ? t("common.none")
                : `${d.lastError ?? ""} ${d.lastStatus === null ? "" : `(${String(d.lastStatus)})`}`.trim(),
          },
          { header: t("webhooks.colWhen"), cell: (d) => when(d.createdAt) },
          {
            header: t("webhooks.colNext"),
            cell: (d) => (d.nextAttemptAt === null ? t("common.none") : when(d.nextAttemptAt)),
          },
          {
            header: t("integ.actions"),
            cell: (d) => (
              <span className="gd-row-actions">
                <button
                  type="button"
                  className="gd-button gd-button--secondary"
                  disabled={action.busy}
                  onClick={() => {
                    void showDetail(d);
                  }}
                >
                  {shown?.id === d.id
                    ? t("webhooks.detailHide")
                    : t("webhooks.detail", { event: d.type })}
                </button>
                {can("webhooks:update") && w.status === "active" && (
                  <>
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      disabled={action.busy}
                      onClick={() => {
                        void action
                          .run(async () => {
                            await api.post(
                              `${base}/deliveries/${encodeURIComponent(d.id)}/redeliver`,
                            );
                          }, t("webhooks.redelivered"))
                          .then(list.reload);
                      }}
                    >
                      {t("webhooks.redeliver", { event: d.type })}
                    </button>
                    <InfoTip
                      label={t("webhooks.redeliver", { event: d.type })}
                      text={t("help.webhooks.redeliver")}
                    />
                  </>
                )}
              </span>
            ),
          },
        ]}
      />
      {shown !== undefined && (
        <section aria-label={t("webhooks.detailTitle")}>
          <h4>{t("webhooks.detailTitle")}</h4>
          <pre className="gd-code">{shown.text}</pre>
        </section>
      )}
      <button type="button" className="gd-button gd-button--secondary" onClick={props.onClose}>
        {t("webhooks.close")}
      </button>
    </Section>
  );
}
