"""Column positions for seven IRRDBU00 record types.

Source: IBM z/OS 3.1 Security Server RACF Macros and Interfaces,
"Record formats produced by the database unload utility".
https://www.ibm.com/docs/en/SSLTBW_3.1.0/com.ibm.zos.v3r1.icha300/format.htm

Positions are 1-based and inclusive, as IBM prints them. The field prefix
(for example USBD_) is dropped here. Only the fields the report needs are listed.
"""

LAYOUTS = {
    "0100": {  # GPBD, group basic data
        "NAME": (6, 13), "SUPGRP_ID": (15, 22),
        "UACC": (44, 51),
    },
    "0200": {  # USBD, user basic data
        "NAME": (6, 13),
        "SPECIAL": (40, 43), "OPER": (45, 48), "REVOKE": (50, 53),
        "LASTJOB_DATE": (114, 123), "AUDITOR": (386, 389),
        "NOPWD": (391, 394), "ROAUDIT": (634, 637),
    },
    "0205": {  # USCON, user connect data
        "NAME": (6, 13), "GRP_ID": (15, 22),
        "GRP_SPECIAL": (84, 87), "GRP_OPER": (89, 92),
        "REVOKE": (94, 97), "GRP_AUDIT": (109, 112),
    },
    "0400": {  # DSBD, data set basic data
        "NAME": (6, 49), "VOL": (51, 56),
        "UACC": (129, 136),
        "WARNING": (484, 487),
    },
    "0404": {  # DSACC, data set access list
        "NAME": (6, 49), "VOL": (51, 56), "AUTH_ID": (58, 65),
        "ACCESS": (67, 74),
    },
    "0500": {  # GRBD, general resource basic data
        "NAME": (6, 251), "CLASS_NAME": (253, 260),
        "UACC": (337, 344),
        "WARNING": (660, 663),
    },
    "0505": {  # GRACC, general resource access list
        "NAME": (6, 251), "CLASS_NAME": (253, 260), "AUTH_ID": (262, 269),
        "ACCESS": (271, 278),
    },
}
