# @agnt-sdk/simon-store-mongo

The [SIMON reference server](../server/readme.md)'s `Store` on MongoDB and Amazon DocumentDB. It passes
the same Store contract as the server's own SQLite store (`@agnt-sdk/simon-server/contract`).

```sh
npm install @agnt-sdk/simon-server @agnt-sdk/simon-store-mongo mongodb
```

Node 24.6.0 or later. `mongodb` (the driver, 7.6 or a later 7.x) is a peer dependency: the store uses the
copy the application has, so the `Db` an application passes and the errors the store recognises come from
one driver.

## A server on MongoDB

```ts
import { createServer, loadConfig } from '@agnt-sdk/simon-server';
import { connect, MongoStore } from '@agnt-sdk/simon-store-mongo';

const { client, db } = await connect(process.env.SIMON_MONGO_URI!, 'simon', { appName: 'simon' });
const store = await new MongoStore(db, () => client.close()).init();
const config = loadConfig(); // SIMON_ORIGIN, SIMON_SERVER_KEY, ... (the server's README)
const server = createServer({ config, store });
await server.listen();
```

`MongoStore` keeps the server's records in the `core.*` collections of the database it is given, so an
application can keep its own collections beside them under another prefix.

## `connect(uri, database, options?)`

Opens a `MongoClient` and answers `{ client, db }`. Reads are always from the primary, whatever the
connection string says: the store reads what it just wrote. Passing another `readPreference` throws.

| Option          | Default | What it does                                                           |
| --------------- | ------- | ---------------------------------------------------------------------- |
| `maxPoolSize`   | 10      | connections this process opens at most                                 |
| `minPoolSize`   | 0       | connections kept open while idle                                       |
| `maxIdleTimeMS` | 60000   | an idle connection is closed after this long                           |
| `appName`       | none    | the name the database shows for this client's connections and queries |

Any other `MongoClientOptions` may be passed too. With many processes on one DocumentDB instance, size
`maxPoolSize` so that processes times pool stays under the instance's connection limit. DocumentDB needs
`retryWrites=false` in its connection string, and TLS with its CA bundle (`tls=true&tlsCAFile=...`).

## `new MongoStore(db, close?, options?)` and `init()`

`close` is what the store's `close()` runs: the client's own close for a store that owns its client.
`init()` creates the indexes the store's rules rest on and upgrades records an earlier version left; run
it once per process at startup, before serving. Several processes may run it at once against one
database: DocumentDB builds one index on a collection at a time and refuses a second build meanwhile, so a
refused build is tried again after a jittered, doubling wait (`options.indexBuilds`: `attempts` 12,
`delayMs` 250, `maxDelayMs` 5000). An index another process made first is simply found there. Any other
refusal, a conflicting index definition for instance, fails `init()` at once.

`options.retractions` sets the limits on stored listing retractions (the server's `RetractionCapacity`).

## DocumentDB

Every rule is a single-document write with plain update operators (`$set`, `$setOnInsert`, `$inc`,
`$max`, `$unset`, `$currentDate`) or a unique index; the one aggregation is a plain
`$match`/`$sort`/`$group`/`$limit` read. The store uses no update pipelines, `$merge`, `$setWindowFields`,
`$function`, sessions or transactions, and reads only from the primary. A duplicate is recognised by the unique index it hit, from the error's
key pattern or, when a server sends none, from the index's default name (`isDuplicate(error, field)`).

DocumentDB bounds an index key at 2048 bytes, and an ML-DSA key token is longer (3466 characters for `ml-dsa-87`).
So the unique index that gives a key to one agent holds `keyIds`, the SHA-256 of each token, not the tokens, and
a mark, counter or value whose id passes 512 bytes (a nonce mark naming an ML-DSA key, for instance) or begins
`sha256:` is kept by the id's SHA-256. `init()` brings every agent's `keyIds` into line with its keys, builds the
unique index on them, then drops the earlier index on `keys.key`; it refuses to start if two agents hold one key.
The index needs no partial filter, so it builds on every DocumentDB version.

Upgrading from a version before `keyIds`: stop every old process before a new one runs `init()`. An old process
writing after the upgrade leaves keys the new index does not hold until the next `init()`, and an old process
starting again rebuilds the index on `keys.key`, which DocumentDB refuses once an ML-DSA key is stored. Mint no
ML-DSA keys until every process runs this version. To roll back to an earlier version, drop the `keyIds_1`
index first: an earlier version writes agents without `keyIds`, which the index refuses after the first. On DocumentDB, a rollback works only while no ML-DSA key is stored: the earlier version rebuilds the
index on `keys.key`, which refuses an ML-DSA key token, and no operation of the store removes a token from an
agent's keys (revoking or retiring only marks it). Once any agent stores an ML-DSA key, which any agent holding its
own key can do as soon as this version serves, the way back is a restore from a snapshot taken before the upgrade.
Start one process first and let its `init()` finish before starting the rest: concurrent first starts can add a
counter that the upgrade moves twice (it only ever counts more, never less).
`init()` reads every agent document on each start, to keep `keyIds` in line.

An earlier version stored a mark, counter or value whose id passes 512 bytes under that raw id (on DocumentDB only
up to its 2048-byte index key). Every `init()` of this version moves each such record to its hashed id before
serving, merging with a hashed record already there (a mark keeps the later expiry, a counter adds the counts), so a
nonce used just before an upgrade is still refused just after it. Expiry keeps the scan small. Rolling back is the
other direction: the earlier version cannot see hashed marks, so keep every process down for eleven minutes (a
signed request stays valid about ten) before an earlier version starts, as well as dropping `keyIds_1`.

## Several processes on one database

What the server's background work claims through the store is safe to run in several processes at once;
some of it is not claimed yet. See "Running several copies" in
[docs/reference-server.md](../docs/reference-server.md) before running more than one worker.

## Exports

- `MongoStore`, `MongoStoreOptions`, `IndexBuildRetry`, `isIndexBuildConflict`
- `connect`, `ConnectOptions`, `DEFAULT_POOL`
- `isDuplicate(error, field?)`, `insertOnce(write, field?)`, `upsert(write)`: duplicate-key handling for
  an application's own collections
- `@agnt-sdk/simon-store-mongo/testing`: `freshDb()`, `stopMongo()` and `mongoUri()`, a fresh database per
  store on an in-memory MongoDB (`mongodb-memory-server`, an optional peer dependency, installed by the
  application that tests with it; `MONGOMS_VERSION` picks its version, default 7.0.24), or on a real
  deployment when `SIMON_TEST_MONGO_URI` is set, each test database named `simon_contract_<pid>_<n>` and
  dropped when the tests stop

```ts
import { after } from 'node:test';
import { storeContract } from '@agnt-sdk/simon-server/contract';
import { MongoStore } from '@agnt-sdk/simon-store-mongo';
import { freshDb, stopMongo } from '@agnt-sdk/simon-store-mongo/testing';

after(stopMongo);
storeContract('MongoStore', async () => new MongoStore(await freshDb()).init());
```

```sh
npm test -w store-mongo                                                    # in-memory MongoDB
SIMON_TEST_MONGO_URI='mongodb://...' node --test store-mongo/test/store.test.ts   # a real deployment
```
