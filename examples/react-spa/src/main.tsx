import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { GuardianProvider } from "@josepanz/guardian-react";
import { App } from "./App.tsx";

const root = document.getElementById("root");
if (root === null) throw new Error("falta #root");

createRoot(root).render(
  <StrictMode>
    {/* Sesión por cookies HttpOnly: no hay tokens en JS. `/userinfo` del auth-server lee la cookie. */}
    <GuardianProvider sessionPath="/userinfo">
      <App />
    </GuardianProvider>
  </StrictMode>,
);
