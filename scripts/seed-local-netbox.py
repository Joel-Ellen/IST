"""Django shell seed: explicitly synthetic inventory and a read-only API token."""
import json
import secrets
from datetime import timedelta

from core.models import ObjectChange
from dcim.models import Device, DeviceRole, DeviceType, Manufacturer, Site
from django.contrib.contenttypes.models import ContentType
from django.utils import timezone
from users.models import ObjectPermission, Token, User

site, _ = Site.objects.get_or_create(name="IST synthetic campus", slug="ist-synthetic")
vendor, _ = Manufacturer.objects.get_or_create(name="IST synthetic vendor", slug="ist-synthetic")
kind, _ = DeviceType.objects.get_or_create(model="Synthetic lab switch", slug="ist-synthetic", manufacturer=vendor)
role, _ = DeviceRole.objects.get_or_create(name="Synthetic lab", slug="ist-synthetic")
ids = []
for index in range(3):
    device, _ = Device.objects.get_or_create(name=f"ist-synthetic-{index}",
        defaults={"site": site, "device_type": kind, "role": role, "status": "active"})
    Device.objects.filter(pk=device.pk).update(last_updated=timezone.now() - timedelta(hours=3 - index))
    ids.append(device.pk)
user, _ = User.objects.get_or_create(username="ist-inventory-reader")
user.set_unusable_password()
user.save()
permission, _ = ObjectPermission.objects.update_or_create(name="IST synthetic inventory read",
    defaults={"actions": ["view"], "constraints": {"name__startswith": "ist-synthetic-"}})
permission.object_types.add(ContentType.objects.get_for_model(Device))
user.object_permissions.add(permission)
change_permission, _ = ObjectPermission.objects.update_or_create(name="IST synthetic inventory deletion log",
    defaults={"actions": ["view"], "constraints": {"changed_object_type_id": ContentType.objects.get_for_model(Device).pk,
                                                  "changed_object_id__in": ids}})
change_permission.object_types.add(ContentType.objects.get_for_model(ObjectChange))
user.object_permissions.add(change_permission)
Token.objects.filter(user=user).delete()
token = Token.objects.create(user=user, key=secrets.token_hex(20), write_enabled=False)
writer, _ = User.objects.get_or_create(username="ist-inventory-writer")
writer.set_unusable_password()
writer.save()
permission, _ = ObjectPermission.objects.update_or_create(name="IST synthetic inventory write",
    defaults={"actions": ["view", "change", "delete"], "constraints": {"name__startswith": "ist-synthetic-"}})
permission.object_types.add(ContentType.objects.get_for_model(Device))
writer.object_permissions.add(permission)
Token.objects.filter(user=writer).delete()
writer_token = Token.objects.create(user=writer, key=secrets.token_hex(20), write_enabled=True)
print(json.dumps({"token": token.key, "writer_token": writer_token.key, "ids": ids, "synthetic": True}))
