import { useLocalization } from "@fluent/react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { useEffect, useState } from "react";
import { initialPage, onOpenPage, type Failure, type SessionId } from "./api";
import { ConnectPage } from "./ConnectPage";
import { EndedPage } from "./EndedPage";
import { SessionView } from "./SessionView";
import { UnattendedPage } from "./UnattendedPage";

type Page =
  | { kind: "connect" }
  | { kind: "unattended" }
  | { kind: "session"; session: SessionId; label: string; viewOnly: boolean }
  | { kind: "ended"; failure: Failure; duringSession: boolean };

export function App() {
  const { l10n } = useLocalization();
  const [page, setPage] = useState<Page>({ kind: "connect" });

  useEffect(() => {
    void getCurrentWindow().setTitle(l10n.getString("app-name"));
  }, [l10n]);

  // `--page unattended` (tray menu, elevated restart), at start or from a
  // second start. A running session is never replaced.
  useEffect(() => {
    const open = (p: string | null) => {
      if (p === "unattended")
        setPage((cur) => (cur.kind === "session" ? cur : { kind: "unattended" }));
    };
    void initialPage().then(open);
    const sub = onOpenPage(open);
    return () => void sub.then((unlisten) => unlisten());
  }, []);

  switch (page.kind) {
    case "connect":
      return (
        <ConnectPage
          onConnected={(session, label, viewOnly) =>
            setPage({ kind: "session", session, label, viewOnly })
          }
          onFailed={(failure) => setPage({ kind: "ended", failure, duringSession: false })}
          onOpenSettings={() => setPage({ kind: "unattended" })}
        />
      );
    case "unattended":
      return <UnattendedPage onBack={() => setPage({ kind: "connect" })} />;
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
