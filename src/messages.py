class paillier_send:
    def __init__(self):
        self.pkey       = None
        self.u          = None
        self.s          = None
        self.usquare    = None

class elgamal_send:
    def __init__(self):
        self.g = None
        self.p = None
        self.q = None
        self.security_bits = None
        self.parameter_set = None

class EntryStorage():
    def __init__(self):
        self.ID             = None
        self.noEncID        = None
        self.value          = None
        self.encValue       = None
        self.encValueInvert = None
        self.ZeroEncoding   = None
        self.OneEncoding    = None
        self.party          = None
        self.sum            = None
        self.equalityCheck  = None
        self.newID          = None

    def __lt__(self, other):

        if self.value is None or other.value is None:
            return False
        return self.value < other.value

    def __le__(self, other):

        if self.value is None or other.value is None:
            return False
        return self.value <= other.value

    def __gt__(self, other):

        if self.value is None or other.value is None:
            return False
        return self.value > other.value

    def __ge__(self, other):

        if self.value is None or other.value is None:
            return False
        return self.value >= other.value

    def __eq__(self, other):

        if self.value is None or other.value is None:
            return False
        return self.value == other.value

    def __ne__(self, other):

        if self.value is None or other.value is None:
            return True
        return self.value != other.value
