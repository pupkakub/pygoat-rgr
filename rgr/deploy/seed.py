from hashlib import md5

from django.contrib.auth.models import User

from introduction.models import CSRF_user_tbl

if not User.objects.filter(username="auditor").exists():
    User.objects.create_user("auditor", "auditor@rgr.test", "Rgr-Audit-2026!")

for name, pwd, balance in [("alice", "alice-rgr-pass", 1000), ("mallory", "mallory-rgr-pass", 0)]:
    CSRF_user_tbl.objects.update_or_create(
        username=name,
        defaults={"password": md5(pwd.encode()).hexdigest(), "balance": balance},
    )

print("seed: ok")
