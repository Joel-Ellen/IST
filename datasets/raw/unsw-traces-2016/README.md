# UNSW Traffic Traces 2016 — actual downloaded source

Official source: https://iotanalytics.unsw.edu.au/iottraces.html
Inventory: https://iotanalytics.unsw.edu.au/resources/List_Of_Devices.txt
Publication: Sivanathan et al., Classifying IoT Devices in Smart Environments Using Network Traffic Characteristics, DOI 10.1109/TMC.2018.2866249.

Downloaded 2026-11-17: all 20 officially listed daily packet-metadata CSV ZIPs, from 16-09-23 to 16-10-12, totaling 114,270,320 archive bytes, plus the publisher device/MAC inventory. These are packet metadata, not pre-aggregated bidirectional flow CSVs. Original archive names/content are retained. SHA-256 and URL for every file are recorded in download_manifest.json. These hashes were calculated after download, not publisher-signed checksums.

The official page displays SPDX MIT-0 and associated text. Preserve the page/citation and review applicability to dataset redistribution before production packaging; this preparation is an exploratory research corpus, not an assertion of legal clearance for all uses. Do not replace this with the old unverified blanket research-only label.

Category mapping is explicit in config/training/unsw2016_labels.csv. Publisher inventory names/MACs are authoritative source facts; conversion into three campus functional classes is a curated project mapping, not publisher-supplied campus labels and not dual-review gold annotation. Devices without equivalent campus categories remain excluded: a household printer is not automatically a self-service campus kiosk, nor a smart plug automatically a sensor.

Re-fetch pinned files without credentials/API keys:

    python -m campus_aegis.training.fetch --manifest datasets/raw/unsw-traces-2016/download_manifest.json --root datasets/raw/unsw-traces-2016

Prepare a new version using config/training/unsw2016.json; existing prepared output is never overwritten. Source ZIPs and prepared artifacts are ignored by version control. Official raw inventory/manifest and this README are provenance artifacts.
