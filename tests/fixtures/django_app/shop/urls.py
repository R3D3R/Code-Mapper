from django.urls import include, path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register(r"items", views.ItemViewSet)

urlpatterns = [
    path("search/", views.search),
    path("u/<str:username>/", views.profile),
    path("login/", views.LoginView.as_view()),
    path("api/", include(router.urls)),
]
