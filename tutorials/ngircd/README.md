# Tutorial - Fuzzing the ngIRCd IRC server

IRC (Internet Relay Chat) is a text-based chat protocol. A client sends one command per line (e.g., `NICK`, `JOIN`, `PRIVMSG`) and the server answers with three-digit numeric replies, which AFLNet uses as states. [ngIRCd](https://github.com/ngircd/ngircd) is a small IRC server written in C.

This tutorial was tested on Ubuntu 22.04 and 24.04. It assumes that AFLNet has been built and that the environment variables have been set as described in the [main README](../../README.md): `$AFLNET` is the AFLNet folder, `$WORKDIR` is your working folder, `$AFLNET` is in `$PATH`, and `AFL_PATH=$AFLNET`.

## Step-1. Download and compile ngIRCd

If you prefer Docker, run these commands from the root of the AFLNet repository and continue with Step-2:

```bash
docker build -f tutorials/ngircd/Dockerfile -t aflnet-ngircd .
docker run -it aflnet-ngircd
```

Otherwise, compile ngIRCd manually:

```bash
sudo apt-get install autoconf automake pkg-config

cd $WORKDIR
git clone https://github.com/ngircd/ngircd.git
cd ngircd
git checkout rel-29
./autogen.sh
CC=afl-gcc ./configure
AFL_USE_ASAN=1 make clean all
```

Set `AFL_USE_ASAN=1` only for `make`, not for `configure`.

## Step-2. Fuzz it

```bash
cd $WORKDIR/ngircd
afl-fuzz -d -i $AFLNET/tutorials/ngircd/in-irc -o out-irc -m none -N tcp://127.0.0.1/6667 -x $AFLNET/tutorials/ngircd/irc.dict -P IRC -D 10000 -W 5 -q 3 -s 3 -E -K -R ./src/ngircd/ngircd -n -f $AFLNET/tutorials/ngircd/ngircd.conf
```

`-n` keeps ngIRCd in the foreground, which AFLNet needs. [ngircd.conf](ngircd.conf) sets `MaxPenaltyTime = 0`, because ngIRCd otherwise makes clients that send many commands wait before it answers them.

`-W 5` makes AFLNet wait up to 5 ms for each reply. With the default of 1 ms, many replies to the seed `registration_oper.raw` are missed.

The state machine that AFLNet infers from the three-digit IRC reply codes is saved in `out-irc/ipsm.dot`.

## Step-3. Replay a crash

Start the server in one terminal:

```bash
cd $WORKDIR/ngircd
./src/ngircd/ngircd -n -f $AFLNET/tutorials/ngircd/ngircd.conf
```

Then replay a test case from another one:

```bash
aflnet-replay out-irc/replayable-crashes/<test case> IRC 6667 5
```
