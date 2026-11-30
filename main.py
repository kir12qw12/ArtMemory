"""Entry point for ArtMemory."""

from __future__ import annotations

import memcore
from gui import App


def main() -> None:
    # SeDebugPrivilege helps with processes owned by other users / protected
    # games. It silently does nothing when the app is not elevated.
    memcore.enable_debug_privilege()
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
