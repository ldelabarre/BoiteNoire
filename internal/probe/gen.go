package probe

//go:generate go tool bpf2go -tags linux -target amd64,arm64 -type proc_event -type conn_event -type conn_bytes -type seed -type file_event bpf probe.bpf.c -- -O2 -g -Wall -I/usr/include/x86_64-linux-gnu
