import argparse
import os
import random
import shutil
import sys
import urllib.request
import zipfile

BUCKET = "https://s3.eu-north-1.amazonaws.com/napierone.com/NapierOne/Data"
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
TYPES = {"docx": b"PK", "pptx": b"PK", "xlsx": b"PK", "pdf": b"%PDF", "doc": OLE, "xls": OLE, "ppt": OLE}
PREFIX = "napierone_"


def zip_url(file_type, size):
    name = file_type.upper()
    return f"{BUCKET}/{name}/{name}-{size}.zip"

def download(url, target):
    with urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=60) as response:
        expected = int(response.headers["Content-Length"])
    if os.path.exists(target) and os.path.getsize(target) == expected:
        print(f"  already donwloaded: {target}")
        return
    print(f"  donwloading {expected / 1e6:.0f} MB from {url}")
    partial = target + ".part"
    with urllib.request.urlopen(url, timeout=60) as response, open(partial, "wb") as out:
        done = 0
        while chunk := response.read(1 << 20):
            out.write(chunk)
            done += len(chunk)
            print(f"\r  {done * 100 // expected:3d}%", end="", flush=True)
    print()
    if os.path.getsize(partial) != expected:
        sys.exit(f"Donwload incomplete: {url}. Run the script again.")
    os.replace(partial, target)

def pick_members(archive, file_type):
    members = []
    for info in archive.infolist():
        name = os.path.basename(info.filename)
        if info.is_dir() or not name[:4].isdigit() or not name.lower().endswith("." + file_type):
            continue
        members.append(info)
    return members

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--types", nargs="+", default=list(TYPES), choices=list(TYPES))
    parser.add_argument("--size", default="tiny", choices=["tiny", "small", "total"])
    parser.add_argument("--holdout", type=float, default=0.25, help="Share of files kept out of training")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--root", default="data/training/static")
    args = parser.parse_args()

    cache = os.path.join(args.root, "napierone_zips")
    train_dir = os.path.join(args.root, "benign_documents", "real")
    holdout_dir = os.path.join(args.root, "document_holdout")
    for folder in (cache, train_dir, holdout_dir):
        os.makedirs(folder, exist_ok=True)

    rng = random.Random(args.seed)
    rows = []
    for file_type in args.types:
        url = zip_url(file_type, args.size)
        archive_path = os.path.join(cache, os.path.basename(url))
        download(url, archive_path)

        with zipfile.ZipFile(archive_path) as archive:
            members = pick_members(archive, file_type)
            rng.shuffle(members)
            cut = round(len(members) * (1 - args.holdout))
            counts = {"train": 0, "holdout": 0, "skipped": 0}
            for index, info in enumerate(members):
                with archive.open(info) as source:
                    if source.read(len(TYPES[file_type])) != TYPES[file_type]:
                        counts["skipped"] += 1
                        continue
                name = PREFIX + os.path.basename(info.filename)
                where = "train" if index < cut else "holdout"
                target = os.path.join(train_dir if where == "train" else holdout_dir, name)
                with archive.open(info) as source, open(target, "wb") as out:
                    shutil.copyfileobj(source, out)
                counts[where] += 1
        rows.append((file_type, counts))

    print(f"\n{'type':6}{'train':>8}{'holdout':>9}{'skipped':>9}")
    for file_type, counts in rows:
        print(f"{file_type:6}{counts['train']:>8}{counts['holdout']:>9}{counts['skipped']:>9}")
    print(f"\nTraining files: {train_dir}\nHoldout files: {holdout_dir}")
    print("Source: NapierOne, Edinburgh Napier University (ENU licence + UK Open Government Licence).")


if __name__ == "__main__":
    main()