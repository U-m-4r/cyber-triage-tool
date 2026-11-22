"""Explicit local EVTX reanalysis. Requires the original hash-matching evidence."""
import argparse
import json
from backend.config import load_config
from backend.reanalysis import reanalyze_evtx
from pymongo import MongoClient


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case-id', required=True)
    parser.add_argument('--file', required=True)
    args = parser.parse_args()
    config = load_config()
    with MongoClient(config['MONGO_URI']) as client:
        print(json.dumps(reanalyze_evtx(client[config['MONGO_DB']], args.case_id, args.file, config)))


if __name__ == '__main__':
    main()
