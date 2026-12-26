from django.contrib.auth.decorators import login_required
from django.db import connection
from django.http import HttpResponse
from django.shortcuts import redirect
from django.views import View
from rest_framework import viewsets
from rest_framework.decorators import action
from rest_framework.permissions import AllowAny


def search(request):
    q = request.GET.get("q", "")
    with connection.cursor() as cursor:
        cursor.execute("SELECT name FROM shop_item WHERE name LIKE '%" + q + "%'")
        rows = cursor.fetchall()
    return HttpResponse("<h1>Results for " + q + "</h1>" + str(rows))


@login_required
def profile(request, username):
    return HttpResponse("hello " + username)


class LoginView(View):
    def post(self, request):
        nxt = request.POST.get("next", "/")
        return redirect(nxt)


class ItemViewSet(viewsets.ModelViewSet):
    permission_classes = [AllowAny]

    @action(detail=True, methods=["post"])
    def restock(self, request, pk=None):
        return HttpResponse("ok")
