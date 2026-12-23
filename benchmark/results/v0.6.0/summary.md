# Benchmark

25 iterations, 10 short sessions.

Client and host are x86_64 Linux on the same gigabit LAN, with OpenSSH 10.0 on
the host. The client machine was busy with other work, the same for all three.

## Time, median ms (95th percentile)

|  | 0.5.2 | new | new, shared service |
|---|---:|---:|---:|
| start, to the first answer | 4.6 (6.1) | 2.6 (3.1) | 2.4 (3.2) |
| first call, login included | 70.0 (292.5) | 70.6 (74.8) | 6.3 (65.3) |
| `echo ok` | 2.5 (3.0) | 2.7 (3.1) | 2.7 (3.1) |
| `uname -a; whoami; pwd` | 4.0 (4.8) | 4.1 (4.9) | 4.2 (4.9) |
| `seq 1 5000` | 3.6 (4.4) | 3.8 (4.3) | 3.9 (4.6) |
| `ls -la /etc \| head -100` | 5.1 (6.1) | 5.2 (6.1) | 5.3 (6.2) |
| `ls /nonexistent` | 3.3 (3.7) | 3.3 (3.8) | 3.3 (3.9) |
| write a 1 KB file | 0.9 (1.8) | 3.4 (3.8) | 3.5 (4.2) |
| read a 1 KB file | 1.0 (2.1) | 3.1 (3.6) | 3.1 (3.6) |
| send a script, run it, fetch its result | 8.2 (9.8) | 8.2 (10.4) | 8.4 (10.9) |
| 16 calls at once | 7.4 (8.6) | 7.9 (8.6) | 7.6 (8.5) |
| end, once its client has left | 15.4 (31.5) | 1.1 (3.2) | 1.1 (1.1) |

## Cost of that run for the server, 651 calls at most

|  | 0.5.2 | new | new, shared service |
|---|---:|---:|---:|
| peak memory, MB | 48 | 17 | 14 |
| CPU per call, ms | 0.29 | 0.35 | 0.27 |

## Size, tokens

|  | 0.5.2 | new | new, shared service |
|---|---:|---:|---:|
| tools | 26 | 3 | 3 |
| their description, read by each session | 5385 | 891 | 891 |
| `echo ok`, sent | 13 | 13 | 13 |
| `echo ok`, received | 18 | 1 | 1 |
| `uname -a; whoami; pwd`, sent | 19 | 19 | 19 |
| `uname -a; whoami; pwd`, received | 73 | 53 | 53 |
| `seq 1 5000`, sent | 17 | 17 | 17 |
| `seq 1 5000`, received | 24016 | 9518 | 9518 |
| `ls -la /etc \| head -100`, sent | 20 | 20 | 20 |
| `ls -la /etc \| head -100`, received | 2679 | 2563 | 2563 |
| `ls /nonexistent`, sent | 15 | 15 | 15 |
| `ls /nonexistent`, received | 42 | 19 | 19 |
| write a 1 KB file, sent | 156 | 154 | 157 |
| write a 1 KB file, received | 29 | 5 | 5 |
| read a 1 KB file, sent | 21 | 18 | 21 |
| read a 1 KB file, received | 164 | 129 | 129 |
| send a script, run it, fetch its result, sent | 117 | 71 | 89 |
| send a script, run it, fetch its result, received | 109 | 36 | 42 |
| 16 calls at once, sent | 224 | 224 | 224 |
| 16 calls at once, received | 304 | 16 | 16 |
