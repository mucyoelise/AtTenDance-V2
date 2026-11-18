"""People of an organization, their face encodings and consent records."""
from app.models.db import get_db


def get(org_id, person_id):
    rows = get_db().execute("SELECT id, first_name, last_name, contact, created_at FROM people "
                            "WHERE id = ? AND org_id = ?", person_id, org_id)
    return rows[0] if rows else None


def search(org_id, query=""):
    """The organization's people with consent date, face samples and last check-in."""
    sql = ("SELECT people.id, first_name, last_name, contact, "
           "(SELECT given_at FROM consents WHERE consents.person_id = people.id ORDER BY id DESC LIMIT 1) AS consent_at, "
           "(SELECT COUNT(*) FROM face_encodings WHERE face_encodings.person_id = people.id) AS samples, "
           "(SELECT MAX(date) FROM attendance WHERE attendance.person_id = people.id) AS last_seen "
           "FROM people WHERE org_id = ?")
    params = [org_id]
    if query:
        # "!" escapes LIKE wildcards (a backslash confuses cs50's SQL tokenizer).
        pattern = "%" + query.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"
        sql += (" AND (first_name LIKE ? ESCAPE '!' OR last_name LIKE ? ESCAPE '!' "
                "OR (first_name || ' ' || last_name) LIKE ? ESCAPE '!' OR contact LIKE ? ESCAPE '!')")
        params += [pattern] * 4
    sql += " ORDER BY last_name, first_name"
    return get_db().execute(sql, *params)


def count(org_id):
    return get_db().execute("SELECT COUNT(*) AS n FROM people WHERE org_id = ?", org_id)[0]["n"]


def count_without_consent(org_id):
    return get_db().execute("SELECT COUNT(*) AS n FROM people WHERE org_id = ? "
                            "AND id NOT IN (SELECT person_id FROM consents)", org_id)[0]["n"]


def names(org_id):
    return get_db().execute("SELECT id, first_name, last_name FROM people WHERE org_id = ? "
                            "ORDER BY last_name, first_name", org_id)


def for_report(org_id):
    return get_db().execute("SELECT id, first_name, last_name, created_at FROM people WHERE org_id = ? "
                            "ORDER BY last_name, first_name", org_id)


def org_of(person_id):
    """The organization a person belongs to, or None if they do not exist."""
    rows = get_db().execute("SELECT org_id FROM people WHERE id = ?", person_id)
    return rows[0]["org_id"] if rows else None


def create(org_id, first_name, last_name, contact, created_at, user_id=None):
    return get_db().execute("INSERT INTO people (org_id, first_name, last_name, contact, created_at, user_id) "
                            "VALUES (?, ?, ?, ?, ?, ?)", org_id, first_name, last_name, contact, created_at, user_id)


def of_user(org_id, user_id):
    """The person record a member account registered in this organization, or None."""
    rows = get_db().execute("SELECT id, first_name, last_name, contact, created_at, user_id FROM people "
                            "WHERE org_id = ? AND user_id = ?", org_id, user_id)
    return rows[0] if rows else None


def unlink_user(org_id, user_id):
    """Keep the person and their history, but no longer tie them to the account."""
    get_db().execute("UPDATE people SET user_id = NULL WHERE org_id = ? AND user_id = ?", org_id, user_id)


def update(org_id, person_id, first_name, last_name, contact):
    get_db().execute("UPDATE people SET first_name = ?, last_name = ?, contact = ? WHERE id = ? AND org_id = ?",
                     first_name, last_name, contact, person_id, org_id)


def delete(org_id, person_id):
    """Remove a person of this organization with their check-ins, faces and consents."""
    db = get_db()
    if not db.execute("SELECT 1 FROM people WHERE id = ? AND org_id = ?", person_id, org_id):
        return False
    # ON DELETE CASCADE also covers these; deleting explicitly keeps intent obvious.
    db.execute("DELETE FROM attendance WHERE person_id = ?", person_id)
    db.execute("DELETE FROM face_encodings WHERE person_id = ?", person_id)
    db.execute("DELETE FROM people WHERE id = ? AND org_id = ?", person_id, org_id)
    return True


# ---------------------------------------------------------------- face encodings

def add_face(person_id, encoding_blob, created_at):
    get_db().execute("INSERT INTO face_encodings (person_id, encoding, created_at) VALUES (?, ?, ?)",
                     person_id, encoding_blob, created_at)


def gallery_rows(org_id):
    """(display names by id, encoding rows) for one organization's people only."""
    db = get_db()
    people = db.execute("SELECT id, first_name, last_name FROM people WHERE org_id = ?", org_id)
    faces = db.execute("SELECT face_encodings.id, person_id, encoding FROM face_encodings "
                       "JOIN people ON people.id = face_encodings.person_id "
                       "WHERE people.org_id = ? ORDER BY face_encodings.id", org_id)
    return people, faces


def org_face_blobs(org_id):
    return [row["encoding"] for row in get_db().execute(
        "SELECT encoding FROM face_encodings JOIN people ON people.id = face_encodings.person_id "
        "WHERE people.org_id = ?", org_id)]


def all_faces():
    """Every stored encoding of every organization (for platform-wide encryption)."""
    return get_db().execute("SELECT id, encoding FROM face_encodings")


def replace_face(face_id, encoding_blob):
    get_db().execute("UPDATE face_encodings SET encoding = ? WHERE id = ?", encoding_blob, face_id)


def delete_faces(org_id, person_id):
    """Remove a person's face encodings (their check-ins stay). Returns how many."""
    return get_db().execute("DELETE FROM face_encodings WHERE person_id IN "
                            "(SELECT id FROM people WHERE id = ? AND org_id = ?)", person_id, org_id)


def face_count(person_id):
    return get_db().execute("SELECT COUNT(*) AS n FROM face_encodings WHERE person_id = ?", person_id)[0]["n"]


# ---------------------------------------------------------------- consents

def add_consent(person_id, version, text_sha256, given_at, recorded_by):
    get_db().execute("INSERT INTO consents (person_id, version, text_sha256, given_at, recorded_by) "
                     "VALUES (?, ?, ?, ?, ?)", person_id, version, text_sha256, given_at, recorded_by)


def latest_consent(person_id):
    rows = get_db().execute("SELECT version, given_at FROM consents WHERE person_id = ? ORDER BY id DESC LIMIT 1",
                            person_id)
    return rows[0] if rows else None
