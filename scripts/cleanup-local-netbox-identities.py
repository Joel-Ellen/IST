"""Revoke the two owned synthetic inventory API identities after verification."""
from users.models import ObjectPermission, User

User.objects.filter(username__in=["ist-inventory-reader", "ist-inventory-writer"]).delete()
ObjectPermission.objects.filter(name__in=["IST synthetic inventory read", "IST synthetic inventory write",
                                       "IST synthetic inventory deletion log"]).delete()
assert not User.objects.filter(username__in=["ist-inventory-reader", "ist-inventory-writer"]).exists()
print("Owned test identities and permissions removed; API tokens revoked.")
