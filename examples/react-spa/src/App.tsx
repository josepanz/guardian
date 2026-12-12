import {
  RequirePermission,
  useGuardian,
  useHasPermission,
  useSession,
} from "@josepanz/guardian-react";

export function App(): React.ReactNode {
  const state = useSession();
  const { fetch: guardianFetch } = useGuardian();
  const canRead = useHasPermission("orders:read");

  if (state.status === "loading") return <p>Cargando sesión…</p>;
  if (state.status === "anonymous") {
    return <p>Sin sesión. Iniciá sesión en el auth-server para continuar.</p>;
  }

  return (
    <main>
      <h1>Hola, {state.session.subject}</h1>
      <p>Puede leer pedidos: {String(canRead)}</p>
      <RequirePermission permission="orders:read" fallback={<p>Sin permiso para ver pedidos.</p>}>
        <button
          type="button"
          onClick={() => {
            // CSRF automático en métodos no seguros; refresh transparente ante 401.
            void guardianFetch("/api/orders", { method: "POST" });
          }}
        >
          Crear pedido
        </button>
      </RequirePermission>
    </main>
  );
}
