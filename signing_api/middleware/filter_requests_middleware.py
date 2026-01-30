from django.http import HttpResponseForbidden

class FilterRequestsMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        allowed_paths = ['/sign/', '/health/']
        ip_address = request.META.get('REMOTE_ADDR')
        if request.path not in allowed_paths:
            #print(ip_address)
            return HttpResponseForbidden("Access Denied")
        return self.get_response(request)