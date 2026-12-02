# UNSW-IoTraffic 2025 — metadata verified, data download blocked

Official page: https://iotanalytics.unsw.edu.au/unsw-iotraffic.html
DOI: https://doi.org/10.5061/dryad.w0vt4b94b
Dataset metadata reports CC0-1.0; pinned version ID 392848. Metadata snapshots are saved beside this README.

Desired initial file: flows.zip, 95,513,089 bytes, publisher SHA-256 91d99c0f6074df6552db2c224c34023ba6b9bbdb18a3d18e6b156c5e6affce64.

As checked 2026-11-17, ordinary official file_stream requests returned 403 and the official public API download links returned 401. Metadata endpoints were accessible. No archive has been downloaded and no authentication/access restriction has been bypassed. Once access is supplied or the official public download is available, verify file size and publisher checksum before ingesting. This is separate from any future LLM API credential.

The actual source layout is flows/<DeviceName>_<DeviceMAC>_flows.csv. The previous UnswIotAdapter's device-directory layout is not assumed compatible. A schema-checked adapter must be written after obtaining this archive. Do not use the already prepared 2016 packet-metadata converter blindly on this corpus.
