# NOTICE — what is NOT in this repository

This repository contains only:

- an original, independently written tool (`src/rtl9210-rom-repair.c`), and
- documentation of measurements and reverse-engineering results.

It does **not** contain, and you must obtain elsewhere:

- **Realtek firmware binaries** (e.g. `RTL9210B_v1.35.6.*.bin`, golden/GD
  images). Firmware packages for RTL9210B are distributed by board/case
  vendors and by the Station-Drivers archive:
  <https://www.station-drivers.com/> (search for "RTL9210").
- **The vendor update tool** (UTHSB MPTool / MPTool Lite / Lite Mini).
  It ships inside the same firmware packages.
- **Any per-unit data**: no configuration pages, flash dumps, serial
  numbers, or identifiers from any specific unit are included. The tool
  takes all such values from the operator at runtime.

Trademarks (Realtek, RTL9210, ORICO, and others) belong to their
respective owners. This project is not affiliated with or endorsed by
Realtek or ORICO.
