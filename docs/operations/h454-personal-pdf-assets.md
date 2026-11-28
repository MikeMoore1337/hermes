# Personal Commander PDF assets

Personal Commander creates basic text and Markdown PDFs with the `pdf-lib` and
`markdown-it` already in the verified BRC bundle, plus these pinned local inputs:

- `@pdf-lib/fontkit` 1.1.1, from the official npm registry, SHA-256
  `6dd0ae9209fce419b2ed76c97166863167b4df56d75fbe3c7f1d1e6e49c85867`.
  Upstream package metadata and README declare MIT. Staging retains its
  unchanged bundled source, README, package metadata and embedded notices.
  The published package does not contain a separate LICENSE file.
- DejaVu Sans from the installed DejaVu fonts package, SHA-256
  `ae7b7855e115a5966d8b1b3f80f254ccc117ec86f9965e202ee2940453837280`.
  Staging retains the accompanying Bitstream Vera/DejaVu copyright notice.

`scripts.h454_personal_pdf_assets.stage` verifies all three source inputs and
the selected archive members before adding them to a disposable release's
`third_party` directory. The normal release manifest must cover the resulting
files. Staging does not download dependencies or execute package hooks.

For HTML, CSS and inline SVG, the release additionally contains the official
Chrome for Testing headless shell 152.0.7977.75, pinned by SHA-256 for Windows
and Linux in `scripts.h454_personal_browser_assets`; the distribution's license
file is retained. Linux stages five pinned Ubuntu 24.04 libraries with their
copyright notices into the release, without installing packages system-wide.
The headless process runs within the existing Windows PSEC job or Linux
bubblewrap namespace; Chrome's nested sandbox is disabled because it cannot
start inside those boundaries. It does not display a window. JavaScript and network resources
are disabled. Referenced local CSS, images and fonts must pass the device's
existing project-path checks; blocked or unavailable resources fail the call.

The tool creates a **new** PDF, inserts or deletes pages into a distinct new
file, and supports page size, margins and landscape orientation. It rejects
overwrites, unsupported resources and other print options. Browser scripting,
remote fetching and the full upstream `write_pdf` contract remain unsupported.
