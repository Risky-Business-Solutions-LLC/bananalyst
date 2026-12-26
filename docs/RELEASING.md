# Releasing a version

GitHub builds the Linux and Windows files. The Mac app is built on the Mac that has the company's
Apple certificate. All files are collected in a **draft**, which only people with write access to this
repository can see. Publishing the draft makes the version public and sets its tag.

---

## 1. Start the build on GitHub

Set the version number in `Cargo.toml` (`cargo build` then updates `Cargo.lock`), `README.md` and
`SECURITY.md`. Write the release notes in `docs/releases/v<version>.md`: the app shows them as plain
text, up to 2,400 characters.

When all of that is on `main`, open the
[Release workflow](https://github.com/Risky-Business-Solutions-LLC/bananalyst/actions/workflows/release.yml),
click **Run workflow** and then the green button. About 15 minutes later, the draft with the Linux and
Windows files is on the [releases page](https://github.com/Risky-Business-Solutions-LLC/bananalyst/releases).

Until the version is published, merge nothing else into `main`, so that the Mac app is built from the
same code. Do not set the tag yourself.

---

## 2. Build the Mac app and add it to the draft

Do this on the Mac that has the certificate *Developer ID Application: Risky Business Solutions LLC*.
The Mac that made the app of 1.2.0 has everything that is needed.

**Build it.** Paste this into Terminal. It downloads the code into a new folder, builds the app, signs
it and has Apple check it. The build takes up to 15 minutes, and Apple's check usually a few more.

```sh
git clone https://github.com/Risky-Business-Solutions-LLC/bananalyst.git bananalyst-release &&
cd bananalyst-release &&
UNIVERSAL=1 NOTARY_PROFILE=bananalyst-notary ./scripts/sign-macos.sh
```

It worked if the last lines say `accepted` and `source=Notarized Developer ID`. Then show the finished
file, `Bananalyst-<version>-macos-universal.dmg`, in the Finder:

```sh
open dist/out
```

Install the app from it and check that it starts.

**Add it to the draft.** On the
[releases page](https://github.com/Risky-Business-Solutions-LLC/bananalyst/releases), click the pencil
next to the draft. Drag the `.dmg` into the box for files, wait until it is uploaded and click **Save
draft**. Do not click *Publish release* yet, because the checksum of the Mac app is still missing.

Then tell the release approver that the Mac app is in the draft. The folder `bananalyst-release` can be
deleted.

If the script stops:

| It says | Do this |
| --- | --- |
| `No Keychain password item found for profile` | The login for Apple's check has another name on this Mac. Use that name after `NOTARY_PROFILE=`, or store the login again with the command at the top of `scripts/sign-macos.sh`. |
| `can't find crate for` `core` or `std` | Run `rustup target add aarch64-apple-darwin x86_64-apple-darwin`, then the script again. |
| `no identity found` | This Mac does not have the certificate. |

---

## 3. Check and publish

A [release approver](../CODE_SIGNING_POLICY.md) downloads the files of the draft on a Mac and checks
them. `V` is the version:

```sh
V=1.2.1
export GH_REPO=Risky-Business-Solutions-LLC/bananalyst
gh release download "v$V" --dir "release-$V" && cd "release-$V"
shasum -a 256 --check SHA256SUMS.txt
spctl --assess --type open --context context:primary-signature --verbose=2 Bananalyst-*.dmg
```

Every line of the first check must end with `OK`, and the second must say `accepted`. Then add the
checksum of the Mac app and publish the draft:

```sh
shasum -a 256 Bananalyst-*.dmg >> SHA256SUMS.txt
gh release upload "v$V" SHA256SUMS.txt --clobber
gh release edit "v$V" --draft=false --latest
```

From then on, the [latest release](https://github.com/Risky-Business-Solutions-LLC/bananalyst/releases/latest)
is this version, and the app offers it to people who use an older one.
