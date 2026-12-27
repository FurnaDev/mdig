For a number of reasons I use MSYS2 UCRT64 on windows, but it lacks a good DNS query tool.
The 'drill' implementation distributed with 'ldns' package ignores all
switches passed on the CLI.

So I choose to start vibe coding 'mdig' using Gemini (free tier).
I am amazed by the result.

A lightweight C DNS lookup utility for Windows / MSYS2 UCRT64
supporting A, AAAA, PTR, MX, TXT, NS, CNAME, SOA, SRV, CAA, DS, RRSIG, DNSKEY records,
custom ports (`-p`), `+short`, `+trace`, and TCP/UDP transport.

## Build & Install (MSYS2 UCRT64)

Install MSYS2 https://www.msys2.org

Add the follwing packages using an UCRT64 terminal

pacman -S --needed mingw-w64-ucrt-x86_64-gcc make

Run
make
make install

Or manually compile it
gcc -O2 -Wall -Wextra mdig.c -o mdig.exe -ldnsapi -liphlpapi -lws2_32


Missing RR types planned to be implemented
ANY
HTTPS
SVCB
TLSA
TSIG This adds wire parsing/display for TSIG records in responses (such as BADKEY / BADTIME / signed responses in the additional section),
     not cryptographic TSIG request signing yet.

Comments are welcome
