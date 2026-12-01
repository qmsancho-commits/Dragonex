# Native component status

No C++ or Java helper is included in this first functional slice. The security and browser workloads are already covered by Python, Qt WebEngine and ClamAV integration; adding a second implementation of SHA-256 or URL heuristics would increase attack surface and maintenance without a measurable benefit. A future native module should be justified by profiling and built with CMake.
