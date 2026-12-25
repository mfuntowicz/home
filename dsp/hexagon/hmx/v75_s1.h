#ifndef HOME_V75_S1_H
#define HOME_V75_S1_H

/* Method 18 is linked only in a dedicated S1 diagnostic build. */
#define HOME_V75_S1_SC 0x12010100u
#define HOME_V75_S1_REQUEST_BYTES (125u * 128u)
#define HOME_V75_S1_REPLY_BYTES (227u * 128u)

int home_v75_s1(const void *request, void *reply);

#endif
