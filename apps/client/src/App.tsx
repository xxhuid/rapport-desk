import { useLocalization } from "@fluent/react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { useEffect, useState } from "react";
import type { Failure, SessionId } from "./api";
import { ConnectPage } from "./ConnectPage";
import { EndedPage } from "./EndedPage";
import { SessionView } from "./SessionView";

type Page =
  | { kind: "connect" }
  | { kind: "session"; session: SessionId; label: string; viewOnly: boolean }
  | { kind: "ended"; failure: Failure; duringSession: boolean };

export function App() {
  const { l10n } = useLocalization();
  const [page, setPage] = useState<Page>({ kind: "connect" });

  useEffect(() => {
    void getCurrentWindow().setTitle(l10n.getString("app-name"));
  }, [l10n]);

  switch (page.kind) {
    case "connect":
      return (
        <ConnectPage
          onConnected={(session, label, viewOnly) =>
            setPage({ kind: "session", session, label, viewOnly })
          }
          onFailed={(failure) => setPage({ kind: "ended", failure, duringSession: false })}
        />
      );
    case "session":
      return (
        <SessionView
          key={page.session}
          session={page.session}
          host={page.label}
          viewOnly={page.viewOnly}
          onEnded={(failure) => setPage({ kind: "ended", failure, duringSession: true })}
          onClosed={() => setPage({ kind: "connect" })}
        />
      );
    case "ended":
      return (
        <EndedPage
          failure={page.failure}
          duringSession={page.duringSession}
          onBack={() => setPage({ kind: "connect" })}
        />
      );
  }
}
