from django.db import connection
from django.http import HttpResponse
from django.urls import path
from django.views.decorators.csrf import csrf_exempt


def health(_request):
    return HttpResponse("ok")


@csrf_exempt
def rows(request):
    with connection.cursor() as cur:
        cur.execute("CREATE TABLE IF NOT EXISTS r (id serial PRIMARY KEY)")
        if request.method == "POST":
            cur.execute("INSERT INTO r DEFAULT VALUES")
            return HttpResponse("ok", status=201)
        cur.execute("SELECT count(*) FROM r")
        return HttpResponse(str(cur.fetchone()[0]))


urlpatterns = [path("", health), path("health", health), path("rows", rows)]
