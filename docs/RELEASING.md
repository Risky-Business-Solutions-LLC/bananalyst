# Releasing a version

GitHub builds the Linux and Windows files. The Mac app is built on the Mac that has the company's
Apple certificate. All files are collected in a **draft**, which only people with write access to this
repository can see. The version is public once the draft is published.

The commands are for version 1.2.1. For another version, change `V=1.2.1` at the top of each block.

---

## 1. Tag the version

Set the version number in `Cargo.toml` (`cargo build` then updates `Cargo.lock`), `README.md` and
`SECURITY.md`. Write the release notes in `docs/releases/v1.2.1.md`: the app shows them as plain text,
up to 2,400 characters. When all of that is on `main`, tag it:

```sh
V=1.2.1
git checkout main && git pull
git tag "v$V" && git push origin "v$V"
```

The [Release workflow](https://github.com/Risky-Business-Solutions-LLC/bananalyst/actions/workflows/release.yml)
puts the Linux and Windows files into a draft, in about 15 minutes. If it does not start, because the
last commit says `[skip ci]`, start it with `gh workflow run release.yml --ref "v$V"`.

---

## 2. Build and sign the Mac app

Do this on the Mac that has the certificate *Developer ID Application: Risky Business Solutions LLC*.
The Mac that made the app of 1.2.0 has everything that is needed.

**Build it.** In Terminal, download the code of the version into a new folder, then build and sign the
app and have Apple check it. The build takes up to 15 minutes, and Apple's check usually a few more.

```sh
V=1.2.1
git clone --branch "v$V" https://github.com/Risky-Business-Solutions-LLC/bananalyst.git "bananalyst-$V"
cd "bananalyst-$V"
UNIVERSAL=1 NOTARY_PROFILE=bananalyst-notary ./scripts/sign-macos.sh
```

It worked if the last lines say `accepted` and `source=Notarized Developer ID`. The file is then
`dist/out/Bananalyst-1.2.1-macos-universal.dmg`. Install it from there and check that it opens.

**Add it to the draft.** On the
[releases page](https://github.com/Risky-Business-Solutions-LLC/bananalyst/releases), click the pencil
next to the draft of the version. Drop the `.dmg` into the box for files, wait until it is uploaded and
click **Save draft**. Do not click *Publish release* yet, because the checksum is still missing. This
does the same in the Terminal window from before:

```sh
gh release upload "v$V" "dist/out/Bananalyst-$V-macos-universal.dmg"
```

Then tell the release approver that the Mac app is in the draft.

If the script stops:

| It says | Do this |
| --- | --- |
| `No Keychain password item found for profile` | The login for Apple's check has another name on this Mac. Use that name after `NOTARY_PROFILE=`, or store the login again with the command at the top of `scripts/sign-macos.sh`. |
| `can't find crate for` `core` or `std` | Run `rustup target add aarch64-apple-darwin x86_64-apple-darwin`, then the script again. |
| `no identity found` | This Mac does not have the certificate. |

---

## 3. Check and publish

A [release approver](../CODE_SIGNING_POLICY.md) downloads the files of the draft and checks them:

```sh
V=1.2.1
export GH_REPO=Risky-Business-Solutions-LLC/bananalyst
gh release download "v$V" --dir "release-$V" && cd "release-$V"
shasum -a 256 --check SHA256SUMS.txt
spctl --assess --type open --context context:primary-signature --verbose=2 "Bananalyst-$V-macos-universal.dmg"
```

Every line of the first check must end with `OK`, and the second must say `accepted` (it needs a Mac).
Then add the checksum of the Mac app and publish the draft:

```sh
shasum -a 256 "Bananalyst-$V-macos-universal.dmg" >> SHA256SUMS.txt
gh release upload "v$V" SHA256SUMS.txt --clobber
gh release edit "v$V" --draft=false --latest
```

From then on, the [latest release](https://github.com/Risky-Business-Solutions-LLC/bananalyst/releases/latest)
is this version, and the app offers it to people who use an older one.
