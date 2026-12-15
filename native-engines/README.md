# Native engine contracts

These reference utilities give the requested C, C++, and Java responsibilities a safe, strict JSON-line interface. They are not invoked automatically by the local demo because the current machine does not have GCC, CMake, or a JDK installed.

## Build

### C

```bash
gcc -O2 -Wall -Wextra -o file_integrity native-engines/c/file_integrity.c -lcrypto
echo '{"path":"/authorized/file"}' | ./file_integrity
```

The utility only accepts an existing regular file, refuses directories, computes a SHA-256 digest with OpenSSL/libcrypto, and never executes the path.

### C++

```bash
g++ -O2 -std=c++17 -Wall -Wextra -o flow_analyzer native-engines/cpp/flow_analyzer.cpp
echo '{"flows":[{"destination":"203.0.113.42","port":3389,"bytes":100}]}' | ./flow_analyzer
```

The flow analyzer reads user-provided JSON-like input in the production contract; the reference implementation demonstrates bounded line-oriented input and anomaly output.

### Java

```bash
javac native-engines/java/EventWorker.java
java -cp native-engines/java EventWorker
```

The worker accepts event lines from stdin, adds processing metadata, and writes JSON lines to stdout. A production deployment should run it as a restricted queue consumer with timeouts and retry/idempotency keys.
