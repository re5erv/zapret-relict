```text
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
@                      ----************                    @
@                --------==       -            -           @
@           :-------         ======-============+.         @
@         --------- :=============-  .===========:         @
@       :-------::   :============-    -=======+*          @
@      ----:           -=========:  :=         .%%:        @
@            .:------:            --      ...     #        @
@      .--------------=              $$$$$$$$$$$$-.        @
@    :--------------=. $$$$$$$$$$$$$$$$$$$$$$$$$$-.        @
@    :--------------=. $$$$$$$$$$$$$$$$$$$$$$$$$$-.        @
@    :-------------==. $$$$$$$$$$$$$$$$$$$$$$$$#:..        @
@    :-------------==. $$$$RESERV$$$$$$$$$$$=....+%%       @
@    :-------------==*-          ---=  $$$$$$ ####%%       @
@    :-------------==+%%%%%%%%%%%%%  = $$$$$$ ####%%       @
@    :--------------========######%% = $$$$$$  ###%%+      @
@    :----------------===========##% = $$$$$$$ ####%+      @
@    :-----------------==========+##%= $$$$$$$ ####%+      @
@    :-------------------==========##-  $$$$$$ ####%+      @
@     -------------------===========##: $$$$$$ ####%+      @
@     --------------------==========##: $$$$$$ ####%%+     @
@      --------------------=========*#: $$$$$$ .####%+     @
@      .--------------------=========+: $$$$$$ .####=.     @
@       .:::::--------------==========: $$$$$$ .##--:#+    @
@       .-----:::::::--------=========: $$$$$$ .#-:*#%+    @
@       .------------:::::::::::::::::          :*####%    @
@        ---------------------========          +###*-     @
@             ----------------========-          ##+       @
@                           --=========          =         @
@                                     =                    @
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
```

# ZAPRET_RELICT

A streamlined, self-tuning fork of the `winws`-based DPI bypass wrapper (anchored on `v1.10.4` / `ALT11` architecture). 

Instead of shipping dozens of static, bloated `.bat` presets that require manual trial-and-error, **zapret-reserv** features a built-in **dynamic strategy generator and two-phase auto-tuner** (inspired by ByeByeDPI) that automatically discovers, validates, and saves the optimal packet desynchronization parameters for your ISP.

---

## Key Features

* **Zero Preset Bloat:** Replaces ~20 hardcoded `.bat` configurations with a single entry point (`start.bat`) and a modular PowerShell engine.
* **Dynamic Strategy Generator (`utils/generate_strategies.ps1`):** Uses the proven `ALT11` multi-slot layout as a structural baseline and dynamically mutates `winws.exe` parameters (desync families, split positions, fooling flags, repeat counts, and payload patterns).
* **Automatic `seqovl` Calculation:** Dynamically scans `bin/` for available `tls_clienthello_*.bin` and `quic_initial_*.bin` payloads and computes exact byte lengths for `--dpi-desync-split-seqovl` on the fly.
* **Two-Phase Auto-Tuner (`utils/autotune.ps1`):**
  1. **Phase 1 (TCP):** Benchmarks generated TCP/TLS strategies directly against endpoints in `utils/targets.txt` until a 100% working match is found.
  2. **Phase 2 (QUIC):** Takes the winning TCP configuration and tunes UDP/443 QUIC parameters via real QUIC Initial packet probes.
* **Persistent Active Config:** Saves the winning parameters to `active_strategy.args` and `active_strategy.json` with dynamic placeholders (`{BIN}`, `{LISTS}`, `{GF_TCP}`, `{GF_UDP}`).

---

## Quick Start

1. Download or clone the repository and extract it to a path without special characters (e.g., `C:\zapret-reserv`).
2. Run **`start.bat`** as Administrator.
3. On first launch, the auto-tuner will automatically scan strategies against your network and save the best configuration.
4. On subsequent launches, use the interactive menu to start the active strategy immediately or trigger a quick/deep re-tune.

---

## Project Structure

```text
zapret-reserv/
├── bin/                        # winws.exe, WinDivert drivers, and binary packet payloads
├── lists/                      # Domain hostlists and IP exclusion sets
├── utils/
│   ├── autotune.ps1            # Two-phase TCP & QUIC strategy benchmark and auto-tuner
│   ├── banner.txt              # Console ASCII logo
│   ├── generate_strategies.ps1 # Dynamic winws.exe argument generator & mutator
│   ├── launcher.ps1            # Interactive CLI menu and process manager
│   └── targets.txt             # Target endpoints used during auto-tuning
├── start.bat                   # Main entry point (requests elevation & launches CLI)
└── README.md
```

---

## Customization

* **Adding Custom Endpoints for Testing:** Edit `utils/targets.txt` and add any HTTPS URL in the format `ServiceName = "https://example.com"`. Then select **Re-run Auto-Tuner** in the `start.bat` menu.
* **Adding Domains to Bypass:** Add target domains to `lists/list-general-user.txt` or exclusions to `lists/list-exclude-user.txt`.
* **Adding Custom Payloads:** Drop any valid `tls_clienthello_*.bin` or `quic_initial_*.bin` capture into `bin/`—the generator will automatically index it and include it in future mutations.

---

## Credits & Upstream

* Core packet processor: [bol-van/zapret](https://github.com) (`winws.exe`)
* Kernel packet capture driver: [basil00/Divert](https://github.com) (`WinDivert`)
* Original preset baseline structure: `Flowseal/zapret-discord-youtube` (`v1.10.4`)
