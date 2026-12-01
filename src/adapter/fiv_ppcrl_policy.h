#ifndef FIV_PPCRL_POLICY_H
#define FIV_PPCRL_POLICY_H
/* Pure, side-effect-free SOAP request-shape policy, shared by the Windows
 * XmlLite classifier and portable regression tests. No credential access. */

enum {
    FIV_PPCRL_OTHER=0, FIV_PPCRL_ENVELOPE=1, FIV_PPCRL_HEADER=2,
    FIV_PPCRL_BODY=3, FIV_PPCRL_ASSOCIATE=4, FIV_PPCRL_DISASSOCIATE=5,
    FIV_PPCRL_UPDATE=6, FIV_PPCRL_QUERY=7, FIV_PPCRL_ENUMERATE=8
};
typedef struct FivPpcrlScan {
    unsigned root, headerSeen, bodySeen, bodyOpen, operation;
} FivPpcrlScan;
static int fivPpcrlPolicy(FivPpcrlScan *s, unsigned start,
                          unsigned depth, unsigned tag, unsigned empty) {
    if (!s) return 0;
    if (!start) {
        /* In XmlLite an EndElement's depth is one deeper than its start. */
        if (depth == 2 && s->bodyOpen) s->bodyOpen = 0;
        return 1;
    }
    if (depth == 0) {
        if (s->root || tag != FIV_PPCRL_ENVELOPE || empty) return 0;
        s->root = 1;
    } else if (depth == 1) {
        if (!s->root) return 0;
        if (tag == FIV_PPCRL_HEADER) {
            if (s->headerSeen || s->bodySeen) return 0;
            s->headerSeen = 1;
        } else if (tag == FIV_PPCRL_BODY) {
            if (s->bodySeen || empty) return 0;
            s->bodySeen = 1; s->bodyOpen = 1;
        } else return 0;
    } else if (depth == 2 && s->bodyOpen) {
        if (s->operation || tag < FIV_PPCRL_ASSOCIATE ||
            tag > FIV_PPCRL_ENUMERATE || empty) return 0;
        s->operation = tag - FIV_PPCRL_ASSOCIATE + 1;
    } else if (tag >= FIV_PPCRL_ASSOCIATE && tag <= FIV_PPCRL_ENUMERATE) {
        /* A request in a SOAP Header or nested extension is not the Body. */
        return 0;
    }
    return 1;
}
static int fivPpcrlPolicyDone(const FivPpcrlScan *s) {
    return s && s->root && s->bodySeen && !s->bodyOpen && s->operation;
}
#endif
