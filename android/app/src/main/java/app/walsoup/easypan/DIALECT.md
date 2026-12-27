# EasyPan dialect

EasyPan is a Bluetooth tunnel. The object is the link: a phone tethered to a computer over RFCOMM. The home screen is a live instrument, not a settings list. Do not restyle it into a generic Linen catalogue.

## Color

Ground is cool gray `#F2F3F5` in light and obsidian `#0E0F12` in dark. `accent` is the sage green the buttons already used (`#2E7D5F` / `#93C5AC`). `danger` is coral (`#B3261E` / `#F0A8B0`).

The word "Connected" and the crossed arrow do not use `accent`. Connected text is `#1E7A4C` / `#34D399`. The arrow is `#0B7A55` / `#34D399` when the link is up, and `#B3261E` / `#F87171` when it is not. Those constants stay next to the dialect. Do not fold them into `accent`.

`recSoft` is not a v2 role. Disconnect still sits on the old wash `#F7E4E2` / `#402024` (`EasyPanDangerSoft`), with coral text.

Scrim is the value the old theme inherited and did not override: slate at 38% in light, black at 50% in dark.

## Type and shape

System sans, monospace for addresses, byte counts, and the live log (`monoDense`). Overline tracking stays 0.5. Cards stay 14dp. The Connect button stays 46dp tall with a 23dp radius. Theme chips stay a 10dp corner. v2's shared pill control is taller than the old 36dp chip; `ThemePill` opts into the tinted style and the checkmark the old pill always drew.

## Mark and hero

The brand mark is the crossed-arrow tile. It inverts against the theme. Home keeps the 2×2 hairline metric grid, the live log, and one thumb-zone action: Connect, or Disconnect while the tunnel is up.

## Packs

`.telemetry` matches this screen (`StatusHeader`, `MetricGrid`, `MonoSurface`). The current home is already that layout in app code. Do not replace it with a showcase study.

Refuse `.audio`, `.choice`, `.editorial`, `.tasks`, and `.overlay`. EasyPan does not record. The notification color stays `EasyPanBlue` (`#0082FC`), outside the dialect.

## Sync

`design/` is module `:design`. Syncing `~/side/linen` replaces that library only. It must not overwrite this file or `EasyPanDialect`.
