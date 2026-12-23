#!/bin/sh
# The record of how tests/data/chains/hostname/*.der were made (Git's OpenSSL 3.5.6; run in an empty scratch directory
# outside the repository; keys are discarded and the signatures differ on every run, so the committed .der files are the
# fixtures). Each is a self-signed non-CA P-256 certificate, valid 3650 days from 2026-12-05, trusted by itself.
mk() { # name subject-CN subjectAltName-or-empty
  if [ -n "$3" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$1.key" -out "$1.pem" -days 3650 \
      -subj "/CN=$2" -addext "subjectAltName=$3" -addext "basicConstraints=CA:FALSE"
  else
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$1.key" -out "$1.pem" -days 3650 \
      -subj "/CN=$2" -addext "basicConstraints=CA:FALSE"
  fi
  openssl x509 -in "$1.pem" -outform DER -out "hostname-$1.der"
  rm "$1.key"
}
mk wild host "DNS:*.example.com,DNS:example.org"
mk partial host "DNS:f*.example.net"
mk ip host "IP:192.0.2.1,IP:2001:db8::1"
mk cnonly www.cn-only.example ""
mk cnsan www.cn-san.example "DNS:other.example"
mk upper host "DNS:WWW.Example.COM"
mk uri host "URI:sip://voice.college.example"
mk wild2 host "DNS:*.*.example.com,DNS:a.*.example.org"
