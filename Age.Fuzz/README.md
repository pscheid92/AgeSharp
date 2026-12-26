# Age.Fuzz

A mutation fuzzer over AgeSharp's parsers and both sides of the plugin protocol. It feeds each
entry point hostile input and checks two things. First, only the exceptions the entry point
documents come out. Second, where AgeSharp can check itself, it agrees with itself.

```sh
make fuzz                         # every target for 60 s, in parallel
make fuzz FUZZ_SECONDS=900        # for longer
dotnet run -c Release --project Age.Fuzz -- run --seconds 300 decrypt plugin   # some targets
dotnet run -c Release --project Age.Fuzz -- run --seed 1234                     # the same mutations
```

It exits 1 when it found anything. It prints each target's input count and its most common
outcomes, `ok` first, which shows how deep the inputs got. Each run draws a seed for the
mutations and prints it; `--seed N` repeats them. Findings are saved to the output
directory (`--out`, by default a new folder under the system's temp directory), one input per
kind of finding: `<hash>.bin` is the input, `<hash>.txt` is what happened. To reproduce one:

```sh
dotnet run -c Release --project Age.Fuzz -- replay decrypt /path/to/<hash>.bin
```

`profile TARGET` times every seed, slowest first, for when a target runs slowly.

## In CI

[`fuzz.yml`](../.github/workflows/fuzz.yml) runs every target on Linux: for 60 seconds on a pull
request, and for 15 minutes every night on `main` or when started by hand. A finding fails the run,
and its two files are in the run's `findings` artifact. Reproduce it from the `.bin`, as above. The
seed in the log is not enough, because some targets start from newly encrypted files each time.

A finding on a pull request may be older than the change, because every run tries other inputs.

## Targets

| Target | Entry point | Allowed | Also checks |
|---|---|---|---|
| `header` | `AgeHeader.Read` | `AgeFormatException` | |
| `armor` | `Armor.Decode` | `AgeFormatException` | |
| `decrypt` | `Identities.Decrypt` (of bytes, and pushed by a function), `DecryptReader` (seekable and piped) | `AgeException` | The four ways agree: the same plaintext, or failures of the same type |
| `identities` | `Identities.Parse` | `FormatException` | Each identity opens what its own recipient wraps |
| `recipients` | `Recipients.Parse` | `FormatException` | What parses encrypts |
| `ssh` | `SshIdentity.Parse` (passphrase `hunter2`) | `FormatException` | A key the passphrase opens opens what its recipient wraps |
| `sshpub` | `Recipients.ParseOne`, `ssh-ed25519` and `ssh-rsa` | `FormatException` | What parses wraps |
| `identity-file` | `EncryptedIdentityFile` (passphrase `fuzz`) | `AgeException` | The file opens what its recipients wrap |
| `plugin` | `AgePlugin.Run`, reading what a client sent | (none) | It ends with one of its exit codes |
| `plugin-client` | `PluginRecipient` and `PluginIdentity` reading what a plugin answered | `AgePluginException` | |

The pipe and the function in `decrypt` take the input in sizes drawn from it, so chunk, line and
armor boundaries fall in every place. The plugin's recipients and identities talk to the user (a
message, a confirmation, a value, a secret), so those exchanges are fuzzed too.

An input still running after ten seconds is a finding (`hang`); its worker then starts again.
Inputs that may take that long are passed over: an identity file with a scrypt work factor above
12, and an SSH key that asks for 25 to 2,048 bcrypt rounds.

## Comparing with go-age

The targets above check AgeSharp against itself. `make compare` checks it against go-age: it asks
both about the same generated files, and reports where they answer differently. A small Go program,
`tools/go-age-oracle`, answers for go-age's library. `make compare` builds it; for the other commands
it must be on `PATH` (`go install -C tools/go-age-oracle .`).

```sh
make compare                                                                  # 20,000 inputs for each of the four
make compare COMPARE_CASES=200000                                             # more
dotnet run -c Release --project Age.Fuzz -- compare --cases 50000 --seed 7 ssh   # one of them
dotnet run -c Release --project Age.Fuzz -- replay compare /path/to/ssh-1.json   # a saved difference
```

| Comparison | Inputs | Both must agree on |
|---|---|---|
| `read` | Age files with nothing wrong, or with one part wrong: a stanza, the header's text, the payload or the armor. A wrong header has the right MAC, and wrong chunks are sealed with the right key, so nothing else gives a reason to refuse them | Whether the file opens, and its plaintext |
| `written` | Files that AgeSharp writes, in each of its seven ways, to every kind of recipient that go-age has a key for | The plaintext, which must be the one encrypted |
| `ssh` | SSH private key files, with small changes to the text around the key, to the DER inside it, or to the parts of an OpenSSH file | Whether it is a key, protected or not, and its public key |
| `sshpub` | SSH public keys as lines of text: `ssh-rsa` keys of other numbers, and keys with small changes to their bytes or to the text around them, often with a good key in the next line | Whether there is a key, and which |

It prints how often both read a kind of input and how often both refuse it. If they never both
read one, that counts as a problem: such inputs test nothing.

The differences that are known, with their reasons, are in `Compare/AgeFiles.cs`,
`Compare/SshKeyFiles.cs` and `Compare/SshPublicKeys.cs`. The comparison counts them, and also
reports one that does not come up any more. It exits 1 for any other difference, and saves an
example of each kind as a `.json`, which `replay` takes, and a `.txt` with both answers.

Before these were checked in, 19 bugs were planted in the library one at a time, such as a header MAC
that is not checked, or a full last chunk that is not marked as the last. Runs of the default size
reported all 19.

## Seeds

Most seeds come from the repository's own test data, read where it lies:
- the C2SP test vectors in `Age.TestKit/testdata`, with their identities and passphrase;
- the SSH test keys in `Age.Tests/TestData/EncryptedSsh`.

Others are generated at startup:
- files encrypted to each `decrypt` identity, empty, one byte, and either side of a chunk boundary;
- encrypted identity files;
- plugin sessions recorded both ways between `AgePlugin` and AgeSharp's client.

`corpus/<target>/` keeps inputs by hand. `corpus/decrypt/header-and-nonce-without-payload` is a
file that ends after its nonce. Only the comparison between the four decrypt paths notices a
pushed `Decrypt` that accepts it, which is how this fuzzer was checked.

## Mutations

The mutations work on raw bytes:
- bit flips, cuts, splices, repeats;
- tokens of the formats (stanza types, armor and PEM markers, plugin commands, lengths, big numbers).

Two more are structure-aware:
- **base64** (PEM bodies, armor, stanza bodies): decoded, mutated, and encoded again;
- **Bech32** (keys, recipients): the bytes, or the 5-bit groups themselves, mutated and encoded again with a valid checksum.

Both reach past the encoding to the parser behind it.

## What it is not

- **Not coverage-guided.** An input joins the pool (up to 20,000) when it ends in an outcome not seen before. An outcome is success, or an exception's type and where it was thrown: the method and IL offset, and the same for an exception it wraps. It is never the message, because messages repeat the input. This stands in for coverage, but nothing steers it toward code it has not reached. One mutant in four starts from an original seed, so a growing pool cannot crowd them out.
- **Not exhaustive.** The targets do not fuzz the encrypt side, nor inputs that only a matching key opens past the header MAC, beyond the generated seeds. The comparison with go-age has both, but it does not run in CI.

Before this was checked in, five bugs were planted in the library and all five were found within a minute:
- a wrong exception type in the Bech32 decoder;
- a wrong exception type in the plugin client;
- a plugin exit code out of range;
- a pushed `Decrypt` that accepted a missing payload;
- a pushed `Decrypt` that failed a cut-off nonce with another exception type than the other three paths.
