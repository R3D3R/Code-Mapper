ROOT_URLCONF = "project.urls"
INSTALLED_APPS = ["django.contrib.admin", "rest_framework", "shop"]
REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"]}
