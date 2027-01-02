import React, { lazy, Suspense } from "react";
import { createRoot } from "react-dom/client";
import { SessionSettingsFab } from "./features/SessionSettingsFab";
import { ConnectionControlOverlay } from "./features/ConnectionControlOverlay";
import { PrivacyScreenOverlay } from "./features/PrivacyScreenOverlay";
import { App } from "./App";
import { I18nProvider, tr } from "./i18n";
import "./styles.css";
import "./themes.css";
import "./features/ConnectionControls.css";
import { installStyleThemeListeners } from "./styleTheme";

const RemoteSessionWindow = lazy(() => import("./features/RemoteSessionWindow").then(module => ({ default: module.RemoteSessionWindow })));

const removeStyleThemeListeners = installStyleThemeListeners();
if (import.meta.hot) import.meta.hot.dispose(removeStyleThemeListeners);

document.documentElement.classList.toggle("remote-session-document", window.location.hash.startsWith("#remote-session"));
document.documentElement.classList.toggle(
  "connection-controls-window",
  ["#connection-controls", "#session-settings-fab", "#privacy-screen"].includes(window.location.hash),
);

createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <I18nProvider>
      {window.location.hash === "#session-settings-fab" ? (
        <SessionSettingsFab />
      ) : window.location.hash === "#connection-controls" ? (
        <ConnectionControlOverlay />
      ) : window.location.hash === "#privacy-screen" ? (
        <PrivacyScreenOverlay />
      ) : window.location.hash.startsWith("#remote-session") ? (
        <Suspense fallback={<p role="status">{tr("正在加载远程会话…", "Loading remote session…")}</p>}>
          <RemoteSessionWindow />
        </Suspense>
      ) : (
        <App />
      )}
    </I18nProvider>
  </React.StrictMode>,
);
