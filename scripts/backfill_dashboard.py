"""Add missing dashboard type counts without changing scores or evidence."""
from backend.app import app
from backend.db import get_db
from backend.integration import LIVE_CASES, artifact_distributions, artifact_summary_groups


def backfill(db):
    query = {**LIVE_CASES, "artifactTypes": {"$exists": False}}
    fields = {"id": 1, "scoredAt": 1, "counts.artifacts": 1, "artifactPriorities": 1}
    updated = skipped = 0
    for case in db.cases.find(query, fields):
        groups = artifact_summary_groups(db, {"case_id": case["id"]})
        priorities, types = artifact_distributions(groups)
        total = case.get("counts", {}).get("artifacts")
        bands = case.get("artifactPriorities", [])
        if sum(types.values()) != total or dict(priorities) != {b["severity"]: b["count"] for b in bands}:
            skipped += 1
            continue
        # Do not overwrite a newer summary if an intake finished during the scan.
        result = db.cases.update_one(
            {**query, "_id": case["_id"], "scoredAt": case.get("scoredAt"), "counts.artifacts": total},
            {"$set": {"artifactTypes": [{"type": key, "count": n} for key, n in types.items()]}})
        updated += result.modified_count
        skipped += 1 - result.modified_count
    return updated, skipped


if __name__ == "__main__":
    with app.app_context():
        updated, skipped = backfill(get_db())
        print(f"Added type counts to {updated} live cases. Skipped {skipped} inconsistent or changed cases.")
