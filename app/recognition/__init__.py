"""Face recognition: detection, matching, liveness, enrolment and kiosk state.

Nothing in this package imports Flask or the database. Callers (the services
and routes) pass in what it needs, such as a gallery loader or a function that
records a check-in, so everything except detect_faces/encode_faces can be
tested with synthetic encodings.
"""


