/* The slots in the store. */
#include <string.h>

#include "apps/otp/otp.h"
#include "core/wipe.h"

static bool printable(const uint8_t *p, size_t len, bool tab)
{
	for (size_t i = 0; i < len; i++) {
		if (tab && p[i] == '\t')
			continue;
		if (p[i] < 0x20 || p[i] > 0x7e)
			return false;
	}
	return true;
}

/* Whether the fields make sense for the type */
static bool valid(const struct otp_slot *s)
{
	uint8_t flags = 0;

	if (s->prefix_len > OTP_PREFIX_MAX || s->secret_len > OTP_SECRET_MAX ||
			s->secret_len == 0)
		return false;

	switch (s->type) {
	case OTP_TYPE_STATIC:
		flags = OTP_FLAG_ENTER;
		if (s->digits || s->prefix_len || s->counter)
			return false;
		if (!printable(s->secret, s->secret_len, true))
			return false;
		break;
	case OTP_TYPE_HOTP:
		flags = OTP_FLAG_ENTER | OTP_FLAG_KEYPAD;
		if (s->digits != 6 && s->digits != 8)
			return false;
		if (s->counter == UINT64_MAX)
			return false;
		if (!printable(s->prefix, s->prefix_len, false))
			return false;
		break;
	case OTP_TYPE_AES:
		flags = OTP_FLAG_ENTER;
		if (s->digits || s->secret_len != OTP_AES_SECRET_LEN)
			return false;
		if (s->counter > OTP_AES_USE_MAX)
			return false;
		break;
	case OTP_TYPE_HMAC:
		flags = OTP_FLAG_BUTTON;
		if (s->digits || s->prefix_len || s->counter)
			return false;
		break;
	default:
		return false;
	}
	return (s->flags & ~flags) == 0;
}

int otp_slot_parse(struct otp_slot *s, const uint8_t *data, size_t len)
{
	memset(s, 0, sizeof(*s));
	if (len < OTP_WIRE_HEADER)
		return OTP_ERR_DATA;
	s->type = data[0];
	s->flags = data[1];
	s->digits = data[2];
	s->prefix_len = data[3];
	s->secret_len = data[4];
	for (int i = 0; i < 8; i++)
		s->counter = (s->counter << 8) | data[5 + i];
	if (s->prefix_len > OTP_PREFIX_MAX || s->secret_len > OTP_SECRET_MAX ||
			len != (size_t)OTP_WIRE_HEADER + s->prefix_len +
			s->secret_len)
		goto bad;
	memcpy(s->prefix, data + OTP_WIRE_HEADER, s->prefix_len);
	memcpy(s->secret, data + OTP_WIRE_HEADER + s->prefix_len,
			s->secret_len);
	if (valid(s))
		return OTP_OK;
bad:
	wipe(s, sizeof(*s));
	return OTP_ERR_DATA;
}

uint8_t otp_slot_phys(uint8_t slot)
{
	uint8_t map = 0;

	if (store_read(OTP_ID_MAP, &map, sizeof(map)) != sizeof(map))
		map = 0;
	return ((slot - 1) ^ map) & 1;
}

int otp_slot_load(uint8_t slot, struct otp_slot *s)
{
	uint8_t rec[OTP_RECORD_MAX];
	int n, r = OTP_ERR_STORE;

	memset(s, 0, sizeof(*s));
	n = store_read(OTP_ID_SLOT(otp_slot_phys(slot)), rec, sizeof(rec));
	if (n == STORE_ERR_NOT_FOUND)
		return OTP_ERR_EMPTY;
	if (n >= 1 && rec[0] == OTP_RECORD_VERSION &&
			otp_slot_parse(s, rec + 1, n - 1) == OTP_OK)
		r = OTP_OK;
	wipe(rec, sizeof(rec));
	return r;
}

int otp_slot_save(uint8_t slot, const struct otp_slot *s)
{
	uint8_t rec[OTP_RECORD_MAX];
	uint8_t *p = rec;
	int r;

	if (!valid(s))
		return OTP_ERR_DATA;
	*p++ = OTP_RECORD_VERSION;
	*p++ = s->type;
	*p++ = s->flags;
	*p++ = s->digits;
	*p++ = s->prefix_len;
	*p++ = s->secret_len;
	for (int i = 7; i >= 0; i--)
		*p++ = (s->counter >> (8 * i)) & 0xff;
	memcpy(p, s->prefix, s->prefix_len);
	p += s->prefix_len;
	memcpy(p, s->secret, s->secret_len);
	p += s->secret_len;

	r = store_write(OTP_ID_SLOT(otp_slot_phys(slot)), rec, p - rec);
	wipe(rec, sizeof(rec));
	if (r == 0)
		return OTP_OK;
	return r == STORE_ERR_FULL ? OTP_ERR_FULL : OTP_ERR_STORE;
}

int otp_slot_delete(uint8_t slot)
{
	int r = store_delete(OTP_ID_SLOT(otp_slot_phys(slot)));

	if (r == 0)
		return OTP_OK;
	return r == STORE_ERR_NOT_FOUND ? OTP_ERR_EMPTY : OTP_ERR_STORE;
}

/* One byte tells which record is which slot, so a swap is one write. */
int otp_slot_swap(void)
{
	uint8_t map = otp_slot_phys(1) ^ 1;
	int r = store_write(OTP_ID_MAP, &map, sizeof(map));

	if (r == 0)
		return OTP_OK;
	return r == STORE_ERR_FULL ? OTP_ERR_FULL : OTP_ERR_STORE;
}
