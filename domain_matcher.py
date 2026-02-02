import fnmatch
def is_allowed(domain, patterns):
    d = (domain or "").lower().rstrip('.')
    return any(fnmatch.fnmatch(d, p.lower()) for p in patterns)
