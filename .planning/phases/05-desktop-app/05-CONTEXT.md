# Phase 5: Desktop app - Context

**Status:** Ready for planning

<domain>
A Slint window for Windows, macOS and Linux that does everything the command line generates, plus encrypted export and opening exports. Installers and signing stay in Phase 6.
</domain>

<decisions>
- Slint under its GPL-3.0 licence, with its software renderer: no graphics driver needed, and the same result in virtual machines.
- A hidden secret is never passed to the window. The toolkit cannot wipe its strings, so it receives one only when the user presses Show.
- Usernames are shown. They are meant to be public.
- A helper process holds the clipboard. macOS ends an app on Quit without running its cleanup, so the helper clears when its pipe from the app closes, for any reason.
- Opening exports is included: someone without a terminal must be able to open their own file.
- The README and docs wording is left to the separate docs session. This phase adds only what is needed for accuracy.
</decisions>
