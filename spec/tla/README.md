# TLA+ model of the sync rules

The rules these modules check, and why, are in [docs/sync-model.md](../../docs/sync-model.md)
§7. Each module has one `MC*.tla` with its bounds and one `.cfg` per configuration;
`check.sh` runs every configuration and compares the outcome with the expected one (the
rules in force hold, the old rules still fail).

```sh
curl -sSfLO https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
spec/tla/check.sh tla2tools.jar     # needs Java 11 or later; about 2 minutes on 4 cores
```

To read a counterexample, run one configuration by hand:

```sh
cd spec/tla && java -cp tla2tools.jar tlc2.TLC -config MCDelivery_device.cfg MCDelivery.tla
```
