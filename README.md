# Post-Quantum Hybrid Key Establishment and Semantic Intrusion Detection for V2X Communications

[![Dataset DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25089869.svg)](https://doi.org/10.5281/zenodo.25089869)

Simulator code, configurations and analysis scripts for the manuscript of the same title
(A. Sandeep, H. Kurunathan, R. Reddy, K. Makkithaya, R. Mahadeva; manuscript under review).

The framework runs in Veins (OMNeT++ 6.0.3 + SUMO 1.15) and combines

* a TLS 1.3 key schedule with a hybrid **X25519 + ML-KEM-768** key exchange
  (OpenSSL 3.x and liboqs; endpoint authentication and certificates use classical ECDSA P-256),
* a **seven-layer intrusion detection pipeline** executed by Roadside Units
  (cryptographic gate, duplicate identity, frequency, timestamp, replay window,
  geographic verification, physics veto / Mahalanobis distance / behavioral drift),
* an authenticated fake-congestion attacker (single-step, kinematically consistent and
  timing-matched variants) on a 5.99 km corridor of Hitec City, Hyderabad, with 21 RSUs.

**Dataset:** the simulation results (per-RSU SQLite logs of every received BSM with
ground-truth labels and IDS decisions, scalar results, run logs) are on Zenodo:
[doi.org/10.5281/zenodo.25089869](https://doi.org/10.5281/zenodo.25089869).

## Repository layout

| Path | Contents |
|---|---|
| `src/veins/modules/application/ioav/` | Vehicle (`IoavApp`) and RSU (`IoavRSUApp`) applications: hybrid handshake, secured BSM, seven-layer IDS, Mahalanobis detector, attacker state machine |
| `src/veins/modules/application/ioav/tests/` | Unit tests, ACVP harness and ACVTS client scripts, SP 800-90B and SP 800-22 assessment scripts and reports |
| `examples/veins/omnetpp.ini` | Every simulation configuration (see the tables below) |
| `examples/veins/hitec_*.sumocfg`, `*.rou.xml`, `hitec_fixed.net.xml`, `hitec.osm` | SUMO scenario (road network imported from OpenStreetMap) |
| `examples/veins/config*.xml` | Radio (analogue model) configurations |
| `examples/veins/scripts/` | Campaign runner, aggregation, figure and table scripts |
| `REPRODUCE.md` | Installation, build, unit tests, entropy / STS / ACVTS procedures |

The rest of the tree is the Veins framework on which the code is built (`README.txt`).

## Build

Install OMNeT++ 6.0.3, SUMO 1.15, OpenSSL 3.x and liboqs, then build Veins and run the
unit tests as described in `REPRODUCE.md` (sections 1 to 3).

## Reproducing the results

Start the SUMO launcher (terminal 1), then run a campaign (terminal 2). Results are written
under `examples/veins/<result-dir>`; finished runs are skipped when a campaign is restarted.

```bash
cd examples/veins
python3 ../../bin/veins_launchd -vv -c /path/to/sumo-1.15.0/bin/sumo -p 9999
```

```bash
python3 examples/veins/scripts/run_campaign.py --tree "$PWD" --logdir logs_v3 \
    --result-dir results_v3 --parallel 1 Scale06:0-19 Scale12:0-19 Scale20:0-19 Scale50:0-19
```

### Final evaluation: 370 runs of 300 s (`results_v3`)

| Configurations | Runs | Used for |
|---|---|---|
| `Scale06`, `Scale12`, `Scale20`, `Scale50` | 4 × 20 | Scalability (resource use, delivery, detection, false blocks) |
| `Late50` | 20 | 50 vehicles, attack at peak load |
| `Ab20-NoGeo`, `Ab20-NoL6`, `Ab20-CryptoOnly`, `Base20-PhysOnly`, `Base20-MahalOnly`, `Base20-GeoOnly` | 6 × 20 | Layer ablation and single-layer baselines (the full pipeline is `Scale20`) |
| `Ramp20`, `Ramp20-PhysOnly`, `Ramp20-GeoOnly` | 3 × 20 | Kinematically consistent attacker |
| `Timed20`, `Timed20-PhysOnly`, `Timed20-GeoOnly` | 3 × 20 | Timing-matched attacker |
| `ClaimSweep`, `RampClaimSweep` | 2 × 5 | Claimed-speed sweep in the operating pipeline |
| `Calib06`, `Calib12`, `Calib20`, `Calib50` | 4 × 5 | Calibration of the Mahalanobis isolation streak (seeds 100 to 104) |

The scenarios used for CPU measurements were run one at a time (`--parallel 1`); the
peak-load runs in batches of six.

### Additional runs

| Configurations | Runs | Used for |
|---|---|---|
| `ClaimSweep-MahalOnly`, `ClaimSweep-MahalOnly-Timed` (`results_v3_mahal`) | 2 × 5 | Mahalanobis score illustration (detector as the only IDS layer, claim at t ≈ 66.8 s) |
| `PL200` … `PL330` (`results_v3_pl`) | 9 × 20 | Path-loss sensitivity, `SimplePathlossModel` with α = 2.0 to 3.3 |
| `Prop20` … `Prop33` (`results_v3_prop`) | 5 × 30 | The submitted manuscript's propagation stack (TwoRay + Nakagami + SimplePathloss), re-run on the final build; no vehicle completes the handshake |

### Aggregation, tables and figures

To work from the published dataset instead of re-running, extract the archives inside
`examples/veins`; they restore the `results_v3*` folders.

```bash
cd examples/veins
python3 scripts/aggregate_v2.py results_v3 results_v3/summary_scale Scale06 Scale12 Scale20 Scale50
python3 scripts/aggregate_v2.py results_v3 results_v3/summary_late Late50
python3 scripts/aggregate_v2.py results_v3 results_v3/summary_ablation Ab20-NoGeo Ab20-NoL6 Ab20-CryptoOnly Base20-PhysOnly Base20-MahalOnly Base20-GeoOnly
python3 scripts/aggregate_v2.py results_v3 results_v3/summary_ramp Ramp20 Ramp20-PhysOnly Ramp20-GeoOnly
python3 scripts/aggregate_v2.py results_v3 results_v3/summary_timed Timed20 Timed20-PhysOnly Timed20-GeoOnly
python3 scripts/aggregate_v2.py results_v3 results_v3/calibration --calibration Calib06 Calib12 Calib20 Calib50
python3 scripts/make_scalability_v3.py --results results_v3 --out figures --separate   # scalability figure
python3 scripts/make_ablation_split_v3.py figures                                       # ablation figure, panels (a) and (b)
python3 scripts/make_mahal_figures_v3.py figures                                        # Mahalanobis scatter, ROC, score table
python3 scripts/make_propagation_v3.py figures                                          # path-loss sensitivity
```

The aggregated `summary.json` / `runs.csv` files used in the manuscript are included in the
dataset (`pqv2x_final_05_summaries_logs`).

## Not included

* **ACVTS credentials.** The ACVTS client scripts need your own NIST-issued certificate,
  key and TOTP seed (`tests/acvts_client/.env.example`); none are part of this repository.
* **NIST STS tool.** Use the reference implementation cited in `REPRODUCE.md`.
* **Random-number samples** (SP 800-90B and SP 800-22 inputs, about 540 MB): in the dataset
  (`pqv2x_rng_09_entropy_samples`); the assessment reports are in
  `tests/entropy_assessment/` and `tests/nist_sts/`.

## License

Code: GNU General Public License v2.0 or later (`COPYING`), as Veins, on which it is built.
Road network: © OpenStreetMap contributors, Open Database License (ODbL).
The dataset on Zenodo is released under CC BY 4.0.

## Citation

If you use this code or the dataset, please cite the manuscript (the reference will be added
on publication) and the dataset:

> A. Sandeep, H. Kurunathan, R. Reddy, K. Makkithaya, R. Mahadeva. *Simulation dataset: Post-Quantum Hybrid
> Key Establishment and Semantic Intrusion Detection for V2X Communications* (version 1.0). Zenodo, 2026.
> https://doi.org/10.5281/zenodo.25089869
