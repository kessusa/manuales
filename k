from django.apps import apps
from django.contrib.auth.management import create_permissions
from django.contrib.contenttypes.management import create_contenttypes

hosting_config = apps.get_app_config('hosting')
print([model.__name__ for model in hosting_config.get_models()])

create_contenttypes(hosting_config, verbosity=2)
create_permissions(hosting_config, verbosity=2)
