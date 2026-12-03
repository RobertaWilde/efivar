// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * test-protect.c - tests for critical EFI variable write protection
 */

#include "fix_coverity.h" // IWYU pragma: keep

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <efivar/efivar.h>

#include "lib.h"
#include "test.h"

#define TEST_SECURITY_GUID \
	EFI_GUID(0xd719b2cb,0x3d3a,0x4596,0xa3bc,0xda,0xd0,0x0e,0x67,0x65,0x6f)

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "%s:%d: check failed: %s\n",	\
				__func__, __LINE__, #cond);		\
			return -1;					\
		}							\
	} while (0)

struct fake_variable {
	bool exists;
	efi_guid_t guid;
	char name[1024];
	uint8_t data[4096];
	size_t data_size;
	uint32_t attributes;
};

static struct fake_variable fake;
static int fail_next_set;
static int set_calls;

static bool
same_guid(efi_guid_t a, efi_guid_t b)
{
	return memcmp(&a, &b, sizeof (a)) == 0;
}

static int
fake_probe(void)
{
	return 1;
}

static int
fake_get_variable(efi_guid_t guid, const char *name, uint8_t **data,
		  size_t *data_size, uint32_t *attributes)
{
	if (!fake.exists || !same_guid(fake.guid, guid) ||
	    strcmp(fake.name, name) != 0) {
		errno = ENOENT;
		return -1;
	}

	*data = malloc(fake.data_size ? fake.data_size : 1);
	if (*data == NULL) {
		errno = ENOMEM;
		return -1;
	}
	memcpy(*data, fake.data, fake.data_size);
	*data_size = fake.data_size;
	*attributes = fake.attributes;
	return 0;
}

static int
fake_set_variable(efi_guid_t guid, const char *name, const uint8_t *data,
		  size_t data_size, uint32_t attributes, mode_t mode)
{
	(void)mode;
	set_calls++;
	if (fail_next_set) {
		fail_next_set = 0;
		errno = EIO;
		return -1;
	}
	if (data_size > sizeof (fake.data)) {
		errno = EOVERFLOW;
		return -1;
	}

	fake.exists = true;
	fake.guid = guid;
	snprintf(fake.name, sizeof (fake.name), "%s", name);
	memcpy(fake.data, data, data_size);
	fake.data_size = data_size;
	fake.attributes = attributes;
	return 0;
}

static int
fake_append_variable(efi_guid_t guid, const char *name, const uint8_t *data,
		     size_t data_size, uint32_t attributes)
{
	if (!fake.exists || !same_guid(fake.guid, guid) ||
	    strcmp(fake.name, name) != 0) {
		errno = ENOENT;
		return -1;
	}
	if (data_size > sizeof (fake.data) - fake.data_size) {
		errno = EOVERFLOW;
		return -1;
	}
	memcpy(fake.data + fake.data_size, data, data_size);
	fake.data_size += data_size;
	fake.attributes = attributes;
	return 0;
}

static int
fake_del_variable(efi_guid_t guid, const char *name)
{
	if (!fake.exists || !same_guid(fake.guid, guid) ||
	    strcmp(fake.name, name) != 0) {
		errno = ENOENT;
		return -1;
	}
	fake.exists = false;
	return 0;
}

static struct efi_var_operations fake_ops = {
	.name = "test",
	.probe = fake_probe,
	.set_variable = fake_set_variable,
	.del_variable = fake_del_variable,
	.get_variable = fake_get_variable,
	.append_variable = fake_append_variable,
};

static int confirmations;

static int
allow_confirm(efi_guid_t guid, const char *name,
	      efi_variable_write_op_t operation,
	      const uint8_t *old_data, size_t old_data_size,
	      uint32_t old_attributes, const uint8_t *new_data,
	      size_t new_data_size, uint32_t new_attributes, void *userdata)
{
	(void)guid;
	(void)name;
	(void)operation;
	(void)old_data;
	(void)old_data_size;
	(void)old_attributes;
	(void)new_data;
	(void)new_data_size;
	(void)new_attributes;
	(void)userdata;
	confirmations++;
	return 0;
}

static void
reset_test(void)
{
	memset(&fake, 0, sizeof (fake));
	fail_next_set = 0;
	set_calls = 0;
	confirmations = 0;
	ops = &fake_ops;
	efi_variable_clear_confirm_callback();
	efi_variable_protect_clear();
	efi_error_clear();
}

static void
store_fake(efi_guid_t guid, const char *name, const uint8_t *data,
	   size_t data_size, uint32_t attributes)
{
	fake.exists = true;
	fake.guid = guid;
	snprintf(fake.name, sizeof (fake.name), "%s", name);
	memcpy(fake.data, data, data_size);
	fake.data_size = data_size;
	fake.attributes = attributes;
}

static int
check_fake(const uint8_t *data, size_t data_size, uint32_t attributes)
{
	if (!fake.exists)
		return -1;
	if (fake.data_size != data_size)
		return -1;
	if (memcmp(fake.data, data, data_size) != 0)
		return -1;
	return fake.attributes == attributes ? 0 : -1;
}

static int
test_secure_boot_protection_and_rollback(void)
{
	const uint8_t old_value[] = { 1 };
	const uint8_t new_value[] = { 0 };
	efi_variable_backup_t *backup = NULL;

	reset_test();
	store_fake(EFI_GLOBAL_GUID, "SecureBoot", old_value,
		   sizeof (old_value), 7);

	CHECK(efi_variable_is_critical(EFI_GLOBAL_GUID, "SecureBoot", 7) == 1);
	CHECK(efi_variable_is_critical(TEST_SECURITY_GUID, "PK", 7) == 1);

	CHECK(efi_set_variable(EFI_GLOBAL_GUID, "SecureBoot", new_value,
			       sizeof (new_value), 7, 0644) < 0);
	CHECK(errno == EPERM);
	CHECK(check_fake(old_value, sizeof (old_value), 7) == 0);
	CHECK(confirmations == 0);

	CHECK(efi_variable_backup_create(EFI_GLOBAL_GUID, "SecureBoot",
					 &backup) == 0);
	efi_variable_set_confirm_callback(allow_confirm, NULL);
	CHECK(efi_set_variable(EFI_GLOBAL_GUID, "SecureBoot", new_value,
			       sizeof (new_value), 7, 0644) == 0);
	CHECK(check_fake(new_value, sizeof (new_value), 7) == 0);
	CHECK(confirmations == 1);

	CHECK(efi_variable_rollback(backup) == 0);
	CHECK(check_fake(old_value, sizeof (old_value), 7) == 0);
	CHECK(confirmations == 1);
	efi_variable_backup_free(backup);
	return 0;
}

static int
test_boot_order_protection_and_rollback(void)
{
	const uint8_t old_value[] = { 0x00, 0x00, 0x01, 0x00 };
	const uint8_t new_value[] = { 0x00, 0x00, 0x02, 0x00 };
	efi_variable_backup_t *backup = NULL;

	reset_test();
	store_fake(EFI_GLOBAL_GUID, "BootOrder", old_value,
		   sizeof (old_value), 7);

	CHECK(efi_variable_is_critical(EFI_GLOBAL_GUID, "BootOrder", 7) == 1);
	CHECK(efi_variable_is_critical(EFI_GLOBAL_GUID, "Boot0001", 7) == 1);
	CHECK(efi_variable_backup_create(EFI_GLOBAL_GUID, "BootOrder",
					 &backup) == 0);
	efi_variable_set_confirm_callback(allow_confirm, NULL);
	CHECK(efi_append_variable(EFI_GLOBAL_GUID, "BootOrder", new_value,
				  sizeof (new_value), 7) == 0);
	CHECK(fake.data_size == sizeof (old_value) + sizeof (new_value));
	CHECK(confirmations == 1);

	CHECK(efi_variable_rollback(backup) == 0);
	CHECK(check_fake(old_value, sizeof (old_value), 7) == 0);
	efi_variable_backup_free(backup);
	return 0;
}

static int
test_custom_protection_and_rollback(void)
{
	efi_guid_t custom = EFI_GUID(0x12345678,0x1234,0x5678,0x9abc,
				     0xde,0xf0,0x11,0x22,0x33,0x44);
	const uint8_t old_value[] = { 1, 2, 3 };
	const uint8_t new_value[] = { 4, 5 };
	efi_variable_backup_t *backup = NULL;

	reset_test();
	store_fake(custom, "CustomCritical", old_value,
		   sizeof (old_value), 7);
	CHECK(efi_variable_protect_add(custom, "CustomCritical", 0, 0) == 0);
	CHECK(efi_variable_is_critical(custom, "CustomCritical", 7) == 1);

	CHECK(efi_del_variable(custom, "CustomCritical") < 0);
	CHECK(errno == EPERM);
	CHECK(fake.exists);

	CHECK(efi_variable_backup_create(custom, "CustomCritical", &backup) == 0);
	efi_variable_set_confirm_callback(allow_confirm, NULL);
	CHECK(efi_set_variable(custom, "CustomCritical", new_value,
			       sizeof (new_value), 7, 0644) == 0);
	CHECK(check_fake(new_value, sizeof (new_value), 7) == 0);
	CHECK(efi_variable_rollback(backup) == 0);
	CHECK(check_fake(old_value, sizeof (old_value), 7) == 0);
	efi_variable_backup_free(backup);
	return 0;
}

static int
test_attribute_rule(void)
{
	efi_guid_t custom = EFI_GUID(0x87654321,0x4321,0x8765,0x4321,
				     0xfe,0xdc,0xba,0x98,0x76,0x54);

	reset_test();
	CHECK(efi_variable_protect_add(custom, "AttrCritical",
				       EFI_VARIABLE_NON_VOLATILE,
				       EFI_VARIABLE_NON_VOLATILE) == 0);
	CHECK(efi_variable_is_critical(custom, "AttrCritical",
				      EFI_VARIABLE_NON_VOLATILE) == 1);
	CHECK(efi_variable_is_critical(custom, "AttrCritical", 0) == 0);
	return 0;
}

static int
test_new_variable_rollback_and_remove(void)
{
	efi_guid_t custom = EFI_GUID(0x55555555,0x6666,0x7777,0x8888,
				     0x99,0xaa,0xbb,0xcc,0xdd,0xee);
	const uint8_t value[] = { 1, 2, 3, 4 };
	efi_variable_backup_t *backup = NULL;

	reset_test();
	CHECK(efi_variable_protect_add(custom, "NewCritical", 0, 0) == 0);
	CHECK(efi_variable_backup_create(custom, "NewCritical", &backup) == 0);
	efi_variable_set_confirm_callback(allow_confirm, NULL);
	CHECK(efi_set_variable(custom, "NewCritical", value, sizeof (value),
			       7, 0644) == 0);
	CHECK(fake.exists);
	CHECK(efi_variable_rollback(backup) == 0);
	CHECK(!fake.exists);
	efi_variable_backup_free(backup);

	CHECK(efi_variable_protect_remove(custom, "NewCritical") == 0);
	efi_variable_clear_confirm_callback();
	CHECK(efi_set_variable(custom, "NewCritical", value, sizeof (value),
			       7, 0644) == 0);
	CHECK(fake.exists);
	return 0;
}

static int
test_noncritical_write_unaffected(void)
{
	efi_guid_t custom = EFI_GUID(0xaaaaaaaa,0xbbbb,0xcccc,0xdddd,
				     0x01,0x02,0x03,0x04,0x05,0x06);
	const uint8_t value[] = { 9, 8, 7 };

	reset_test();
	efi_variable_set_confirm_callback(allow_confirm, NULL);
	CHECK(efi_variable_is_critical(custom, "Harmless", 7) == 0);
	CHECK(efi_set_variable(custom, "Harmless", value, sizeof (value),
			       7, 0644) == 0);
	CHECK(check_fake(value, sizeof (value), 7) == 0);
	CHECK(confirmations == 0);
	CHECK(efi_del_variable(custom, "Harmless") == 0);
	CHECK(!fake.exists);
	CHECK(confirmations == 0);
	return 0;
}

static int
test_automatic_rollback_on_failure(void)
{
	const uint8_t old_value[] = { 0x00, 0x00, 0x01, 0x00 };
	const uint8_t new_value[] = { 0x00, 0x00, 0x02, 0x00 };

	reset_test();
	store_fake(EFI_GLOBAL_GUID, "BootOrder", old_value,
		   sizeof (old_value), 7);
	efi_variable_set_confirm_callback(allow_confirm, NULL);
	fail_next_set = 1;

	CHECK(efi_set_variable(EFI_GLOBAL_GUID, "BootOrder", new_value,
			       sizeof (new_value), 7, 0644) < 0);
	CHECK(errno == EIO);
	CHECK(check_fake(old_value, sizeof (old_value), 7) == 0);
	CHECK(confirmations == 1);
	CHECK(set_calls == 2);
	return 0;
}

static int
test_checked_api(void)
{
	const uint8_t old_value[] = { 0x00, 0x00, 0x01, 0x00 };
	const uint8_t new_value[] = { 0x00, 0x00, 0x03, 0x00 };

	reset_test();
	store_fake(EFI_GLOBAL_GUID, "BootOrder", old_value,
		   sizeof (old_value), 7);
	CHECK(efi_set_variable_checked(EFI_GLOBAL_GUID, "BootOrder",
				       new_value, sizeof (new_value), 7, 0644,
				       NULL, NULL) < 0);
	CHECK(errno == EPERM);
	CHECK(check_fake(old_value, sizeof (old_value), 7) == 0);
	CHECK(efi_set_variable_checked(EFI_GLOBAL_GUID, "BootOrder",
				       new_value, sizeof (new_value), 7, 0644,
				       allow_confirm, NULL) == 0);
	CHECK(check_fake(new_value, sizeof (new_value), 7) == 0);
	return 0;
}

int
main(void)
{
	int status = 0;

	test(test_secure_boot_protection_and_rollback);
	test(test_boot_order_protection_and_rollback);
	test(test_custom_protection_and_rollback);
	test(test_attribute_rule);
	test(test_new_variable_rollback_and_remove);
	test(test_noncritical_write_unaffected);
	test(test_automatic_rollback_on_failure);
	test(test_checked_api);
	efi_variable_protect_clear();
	return status;
}

// vim:fenc=utf-8:tw=75:noet
