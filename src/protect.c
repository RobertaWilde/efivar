// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * libefivar - library for the manipulation of EFI variables
 *
 * Policy, confirmation, and rollback support for critical EFI variables.
 */

#include "fix_coverity.h" // IWYU pragma: keep

#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "efivar.h"
#include "lib.h"
#include "protect.h"

#define EFI_SECURITY_GUID \
	EFI_GUID(0xd719b2cb,0x3d3a,0x4596,0xa3bc,0xda,0xd0,0x0e,0x67,0x65,0x6f)

#define CRITICAL_ATTRIBUTE_MASK \
	(EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS | \
	 EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS | \
	 EFI_VARIABLE_ENHANCED_AUTHENTICATED_ACCESS)

#define MAX_VARIABLE_NAME	1024

struct protect_rule {
	const char *name;
	efi_guid_t guid;
	uint32_t attribute_mask;
	uint32_t attribute_value;
};

static const struct protect_rule builtin_rules[] = {
	{ "PK", EFI_SECURITY_GUID, 0, 0 },
	{ "KEK", EFI_SECURITY_GUID, 0, 0 },
	{ "db", EFI_SECURITY_GUID, 0, 0 },
	{ "dbx", EFI_SECURITY_GUID, 0, 0 },
	{ "dbt", EFI_SECURITY_GUID, 0, 0 },
	{ "dbr", EFI_SECURITY_GUID, 0, 0 },
	{ "PKDefault", EFI_SECURITY_GUID, 0, 0 },
	{ "KEKDefault", EFI_SECURITY_GUID, 0, 0 },
	{ "dbDefault", EFI_SECURITY_GUID, 0, 0 },
	{ "dbxDefault", EFI_SECURITY_GUID, 0, 0 },
	{ "dbtDefault", EFI_SECURITY_GUID, 0, 0 },
	{ "dbrDefault", EFI_SECURITY_GUID, 0, 0 },

	{ "SecureBoot", EFI_GLOBAL_GUID, 0, 0 },
	{ "SetupMode", EFI_GLOBAL_GUID, 0, 0 },
	{ "CustomMode", EFI_GLOBAL_GUID, 0, 0 },
	{ "AuditMode", EFI_GLOBAL_GUID, 0, 0 },
	{ "DeployedMode", EFI_GLOBAL_GUID, 0, 0 },
	{ "VendorKeys", EFI_GLOBAL_GUID, 0, 0 },
	{ "OsIndications", EFI_GLOBAL_GUID, 0, 0 },
	{ "OsIndicationsSupported", EFI_GLOBAL_GUID, 0, 0 },

	{ "BootOrder", EFI_GLOBAL_GUID, 0, 0 },
	{ "BootNext", EFI_GLOBAL_GUID, 0, 0 },
	{ "BootCurrent", EFI_GLOBAL_GUID, 0, 0 },
	{ "Boot####", EFI_GLOBAL_GUID, 0, 0 },
	{ "DriverOrder", EFI_GLOBAL_GUID, 0, 0 },
	{ "Driver####", EFI_GLOBAL_GUID, 0, 0 },
	{ "KeyOrder", EFI_GLOBAL_GUID, 0, 0 },
	{ "Key####", EFI_GLOBAL_GUID, 0, 0 },
	{ "SysPrepOrder", EFI_GLOBAL_GUID, 0, 0 },
	{ "SysPrep####", EFI_GLOBAL_GUID, 0, 0 },
	{ "PlatformRecovery####", EFI_GLOBAL_GUID, 0, 0 },
};

static struct protect_rule *custom_rules;
static size_t n_custom_rules;

static efi_variable_confirm_fn default_confirm;
static void *default_confirm_userdata;

struct efi_variable_backup {
	efi_guid_t guid;
	char *name;
	bool existed;
	uint8_t *data;
	size_t data_size;
	uint32_t attributes;
};

static bool
guid_equal(efi_guid_t a, efi_guid_t b)
{
	return memcmp(&a, &b, sizeof (a)) == 0;
}

static bool
name_matches(const char *pattern, const char *name)
{
	while (*pattern != '\0') {
		if (*pattern == '*') {
			if (pattern[1] == '\0')
				return true;
			return false;
		}
		if (*name == '\0')
			return false;
		if (*pattern == '#') {
			if (!isxdigit((unsigned char)*name))
				return false;
		} else if (*pattern != '?' && *pattern != *name) {
			return false;
		}
		pattern++;
		name++;
	}
	return *name == '\0';
}

static bool
rule_matches(const struct protect_rule *rule, efi_guid_t guid,
	     const char *name, uint32_t attributes)
{
	if (!guid_equal(rule->guid, guid))
		return false;
	if (!name_matches(rule->name, name))
		return false;
	if (rule->attribute_mask == 0)
		return true;
	return (attributes & rule->attribute_mask) == rule->attribute_value;
}

static bool
critical_attributes(uint32_t attributes)
{
	return (attributes & CRITICAL_ATTRIBUTE_MASK) != 0;
}

static bool
is_critical(efi_guid_t guid, const char *name, uint32_t attributes)
{
	for (size_t i = 0;
	     i < sizeof (builtin_rules) / sizeof (builtin_rules[0]);
	     i++) {
		if (rule_matches(&builtin_rules[i], guid, name, attributes))
			return true;
	}

	for (size_t i = 0; i < n_custom_rules; i++) {
		if (rule_matches(&custom_rules[i], guid, name, attributes))
			return true;
	}

	return critical_attributes(attributes);
}

int NONNULL(2) PUBLIC
efi_variable_is_critical(efi_guid_t guid, const char *name,
			 uint32_t attributes)
{
	if (name == NULL) {
		errno = EINVAL;
		return -1;
	}
	return is_critical(guid, name, attributes) ? 1 : 0;
}

int NONNULL(2) PUBLIC
efi_variable_is_critical_write(efi_guid_t guid, const char *name,
			       uint32_t old_attributes,
			       uint32_t new_attributes)
{
	if (name == NULL) {
		errno = EINVAL;
		return -1;
	}
	return (is_critical(guid, name, old_attributes) ||
		is_critical(guid, name, new_attributes)) ? 1 : 0;
}

int NONNULL(2) PUBLIC
efi_variable_protect_add(efi_guid_t guid, const char *name,
			 uint32_t attribute_mask, uint32_t attribute_value)
{
	struct protect_rule *new_rules;
	char *copy = NULL;
	size_t new_count;

	if (name == NULL || name[0] == '\0' || strlen(name) > MAX_VARIABLE_NAME) {
		errno = EINVAL;
		return -1;
	}

	for (size_t i = 0; i < n_custom_rules; i++) {
		if (guid_equal(custom_rules[i].guid, guid) &&
		    strcmp(custom_rules[i].name, name) == 0 &&
		    custom_rules[i].attribute_mask == attribute_mask &&
		    custom_rules[i].attribute_value == attribute_value)
			return 0;
	}

	copy = strdup(name);
	if (copy == NULL) {
		efi_error("strdup failed");
		return -1;
	}

	if (n_custom_rules == SIZE_MAX / sizeof (*custom_rules)) {
		free(copy);
		errno = EOVERFLOW;
		return -1;
	}
	new_count = n_custom_rules + 1;
	new_rules = realloc(custom_rules, new_count * sizeof (*custom_rules));
	if (new_rules == NULL) {
		int saved_errno = errno;
		free(copy);
		errno = saved_errno;
		efi_error("realloc failed");
		return -1;
	}

	custom_rules = new_rules;
	custom_rules[n_custom_rules++] = (struct protect_rule) {
		.name = copy,
		.guid = guid,
		.attribute_mask = attribute_mask,
		.attribute_value = attribute_value,
	};
	return 0;
}

int NONNULL(2) PUBLIC
efi_variable_protect_remove(efi_guid_t guid, const char *name)
{
	if (name == NULL) {
		errno = EINVAL;
		return -1;
	}

	for (size_t i = 0; i < n_custom_rules; ) {
		if (!guid_equal(custom_rules[i].guid, guid) ||
		    strcmp(custom_rules[i].name, name) != 0) {
			i++;
			continue;
		}

		free((char *)custom_rules[i].name);
		memmove(&custom_rules[i], &custom_rules[i + 1],
			(n_custom_rules - i - 1) * sizeof (*custom_rules));
		n_custom_rules--;
	}
	return 0;
}

int PUBLIC
efi_variable_protect_clear(void)
{
	for (size_t i = 0; i < n_custom_rules; i++)
		free((char *)custom_rules[i].name);
	free(custom_rules);
	custom_rules = NULL;
	n_custom_rules = 0;
	return 0;
}

int PUBLIC
efi_variable_set_confirm_callback(efi_variable_confirm_fn confirm,
				  void *userdata)
{
	default_confirm = confirm;
	default_confirm_userdata = userdata;
	return 0;
}

void PUBLIC
efi_variable_clear_confirm_callback(void)
{
	default_confirm = NULL;
	default_confirm_userdata = NULL;
}

static const char *
operation_name(efi_variable_write_op_t operation)
{
	switch (operation) {
	case EFI_VARIABLE_WRITE_SET:
		return "set";
	case EFI_VARIABLE_WRITE_APPEND:
		return "append";
	case EFI_VARIABLE_WRITE_DELETE:
		return "delete";
	default:
		return "write";
	}
}

static int
confirm_write(efi_guid_t guid, const char *name,
	      efi_variable_write_op_t operation,
	      const efi_variable_backup_t *old,
	      const uint8_t *new_data, size_t new_data_size,
	      uint32_t new_attributes,
	      efi_variable_confirm_fn confirm, void *userdata)
{
	bool use_default = confirm == NULL;
	int rc;

	if (use_default)
		confirm = default_confirm;
	if (confirm == NULL) {
		errno = EPERM;
		efi_error("critical variable %s requires confirmation",
			  name);
		return -1;
	}

	rc = confirm(guid, name, operation,
		     old ? old->data : NULL,
		     old ? old->data_size : 0,
		     old ? old->attributes : 0,
		     new_data, new_data_size, new_attributes,
		     use_default ? default_confirm_userdata : userdata);
	if (rc != 0) {
		if (errno == 0)
			errno = ECANCELED;
		efi_error("%s of critical variable %s was not confirmed",
			  operation_name(operation), name);
		return -1;
	}
	return 0;
}

static int
raw_get_variable(efi_guid_t guid, const char *name, uint8_t **data,
		 size_t *data_size, uint32_t *attributes)
{
	if (ops == NULL || ops->get_variable == NULL) {
		errno = ENOSYS;
		efi_error("get_variable() is not implemented");
		return -1;
	}
	return ops->get_variable(guid, name, data, data_size, attributes);
}

static int
raw_set_variable(efi_guid_t guid, const char *name, const uint8_t *data,
		 size_t data_size, uint32_t attributes, mode_t mode)
{
	if (ops == NULL || ops->set_variable == NULL) {
		errno = ENOSYS;
		efi_error("set_variable() is not implemented");
		return -1;
	}
	return ops->set_variable(guid, name, data, data_size, attributes, mode);
}

static int
raw_del_variable(efi_guid_t guid, const char *name)
{
	if (ops == NULL || ops->del_variable == NULL) {
		errno = ENOSYS;
		efi_error("del_variable() is not implemented");
		return -1;
	}
	return ops->del_variable(guid, name);
}

int NONNULL(2, 3) PUBLIC
efi_variable_backup_create(efi_guid_t guid, const char *name,
			   efi_variable_backup_t **backup)
{
	efi_variable_backup_t *result;
	int rc;

	if (backup == NULL || name == NULL) {
		errno = EINVAL;
		return -1;
	}
	*backup = NULL;

	result = calloc(1, sizeof (*result));
	if (result == NULL) {
		efi_error("calloc failed");
		return -1;
	}
	result->guid = guid;
	result->name = strdup(name);
	if (result->name == NULL) {
		int saved_errno = errno;
		free(result);
		errno = saved_errno;
		efi_error("strdup failed");
		return -1;
	}

	rc = raw_get_variable(guid, name, &result->data,
			      &result->data_size, &result->attributes);
	if (rc < 0) {
		if (errno == ENOENT) {
			result->existed = false;
			result->data = NULL;
			result->data_size = 0;
			result->attributes = 0;
			*backup = result;
			return 0;
		}
		int saved_errno = errno;
		efi_variable_backup_free(result);
		errno = saved_errno;
		return -1;
	}

	result->existed = true;
	*backup = result;
	return 0;
}

int NONNULL(1) PUBLIC
efi_variable_backup_restore(efi_variable_backup_t *backup)
{
	if (backup == NULL) {
		errno = EINVAL;
		return -1;
	}

	if (backup->existed)
		return raw_set_variable(backup->guid, backup->name,
					backup->data, backup->data_size,
					backup->attributes, 0600);

	if (raw_del_variable(backup->guid, backup->name) == 0)
		return 0;
	if (errno == ENOENT)
		return 0;
	return -1;
}

int NONNULL(1) PUBLIC
efi_variable_rollback(efi_variable_backup_t *backup)
{
	return efi_variable_backup_restore(backup);
}

void PUBLIC
efi_variable_backup_free(efi_variable_backup_t *backup)
{
	if (backup == NULL)
		return;
	free(backup->name);
	free(backup->data);
	free(backup);
}

static int
raw_append_variable(efi_guid_t guid, const char *name, const uint8_t *data,
		    size_t data_size, uint32_t attributes)
{
	uint8_t *old_data = NULL;
	size_t old_data_size = 0;
	uint32_t old_attributes = 0;
	uint8_t *combined;
	size_t combined_size;
	int rc;

	if (ops != NULL && ops->append_variable != NULL)
		return ops->append_variable(guid, name, data, data_size,
					    attributes);

	rc = raw_get_variable(guid, name, &old_data, &old_data_size,
			      &old_attributes);
	if (rc < 0) {
		if (errno != ENOENT)
			return -1;
		attributes &= ~EFI_VARIABLE_APPEND_WRITE;
		return raw_set_variable(guid, name, data, data_size,
					attributes, 0600);
	}

	if ((old_attributes | EFI_VARIABLE_APPEND_WRITE) !=
	    (attributes | EFI_VARIABLE_APPEND_WRITE)) {
		free(old_data);
		errno = EINVAL;
		return -1;
	}

	if (data_size > SIZE_MAX - old_data_size) {
		free(old_data);
		errno = EOVERFLOW;
		return -1;
	}
	combined_size = old_data_size + data_size;
	combined = malloc(combined_size);
	if (combined == NULL) {
		free(old_data);
		efi_error("malloc failed");
		return -1;
	}
	memcpy(combined, old_data, old_data_size);
	memcpy(combined + old_data_size, data, data_size);
	old_attributes &= ~EFI_VARIABLE_APPEND_WRITE;

	rc = raw_del_variable(guid, name);
	if (rc == 0)
		rc = raw_set_variable(guid, name, combined, combined_size,
				      old_attributes, 0600);

	free(combined);
	free(old_data);
	return rc;
}

static int
protect_old_value(efi_guid_t guid, const char *name, uint32_t new_attributes,
		  efi_variable_backup_t **old, bool *critical)
{
	int rc;
	int saved_errno;

	*critical = is_critical(guid, name, new_attributes);
	if (*critical) {
		if (efi_variable_backup_create(guid, name, old) < 0)
			return -1;
		return 0;
	}

	saved_errno = errno;
	errno = 0;
	rc = efi_variable_backup_create(guid, name, old);
	if (rc == 0) {
		if (is_critical(guid, name, (*old)->attributes)) {
			*critical = true;
			return 0;
		}
		efi_variable_backup_free(*old);
		*old = NULL;
	} else {
		/*
		 * A read failure must not turn a non-critical write into a
		 * failure.  The actual write still decides whether it succeeds.
		 */
		*old = NULL;
		efi_error_clear();
	}
	errno = saved_errno;
	return 0;
}

static void
rollback_after_failure(const efi_variable_backup_t *old)
{
	int saved_errno = errno;

	if (old != NULL && efi_variable_backup_restore((efi_variable_backup_t *)old) < 0)
		efi_error("failed to roll back critical variable");
	errno = saved_errno;
}

int NONNULL(2, 3)
efi_protect_set_variable(efi_guid_t guid, const char *name,
			 const uint8_t *data, size_t data_size,
			 uint32_t attributes, mode_t mode,
			 efi_variable_confirm_fn confirm, void *userdata)
{
	efi_variable_backup_t *old = NULL;
	bool critical = false;
	int rc;

	rc = protect_old_value(guid, name, attributes, &old, &critical);
	if (rc < 0)
		return -1;

	if (critical &&
	    confirm_write(guid, name, EFI_VARIABLE_WRITE_SET, old,
			  data, data_size, attributes,
			  confirm, userdata) < 0) {
		efi_variable_backup_free(old);
		return -1;
	}

	rc = raw_set_variable(guid, name, data, data_size, attributes, mode);
	if (rc < 0 && critical)
		rollback_after_failure(old);
	efi_variable_backup_free(old);
	return rc;
}

int NONNULL(2, 3)
efi_protect_append_variable(efi_guid_t guid, const char *name,
			    const uint8_t *data, size_t data_size,
			    uint32_t attributes,
			    efi_variable_confirm_fn confirm, void *userdata)
{
	efi_variable_backup_t *old = NULL;
	bool critical = false;
	int rc;

	rc = protect_old_value(guid, name, attributes, &old, &critical);
	if (rc < 0)
		return -1;

	if (critical &&
	    confirm_write(guid, name, EFI_VARIABLE_WRITE_APPEND, old,
			  data, data_size, attributes,
			  confirm, userdata) < 0) {
		efi_variable_backup_free(old);
		return -1;
	}

	rc = raw_append_variable(guid, name, data, data_size, attributes);
	if (rc < 0 && critical)
		rollback_after_failure(old);
	efi_variable_backup_free(old);
	return rc;
}

int NONNULL(2)
efi_protect_del_variable(efi_guid_t guid, const char *name,
			 efi_variable_confirm_fn confirm, void *userdata)
{
	efi_variable_backup_t *old = NULL;
	bool critical = false;
	int rc;

	rc = protect_old_value(guid, name, 0, &old, &critical);
	if (rc < 0)
		return -1;

	if (critical &&
	    confirm_write(guid, name, EFI_VARIABLE_WRITE_DELETE, old,
			  NULL, 0, 0, confirm, userdata) < 0) {
		efi_variable_backup_free(old);
		return -1;
	}

	rc = raw_del_variable(guid, name);
	if (rc < 0 && critical)
		rollback_after_failure(old);
	efi_variable_backup_free(old);
	return rc;
}

int NONNULL(2, 3) PUBLIC
efi_set_variable_checked(efi_guid_t guid, const char *name,
			 const uint8_t *data, size_t data_size,
			 uint32_t attributes, mode_t mode,
			 efi_variable_confirm_fn confirm, void *userdata)
{
	return efi_protect_set_variable(guid, name, data, data_size,
					attributes, mode, confirm, userdata);
}

int NONNULL(2, 3) PUBLIC
efi_append_variable_checked(efi_guid_t guid, const char *name,
			    const uint8_t *data, size_t data_size,
			    uint32_t attributes,
			    efi_variable_confirm_fn confirm, void *userdata)
{
	return efi_protect_append_variable(guid, name, data, data_size,
					   attributes, confirm, userdata);
}

int NONNULL(2) PUBLIC
efi_del_variable_checked(efi_guid_t guid, const char *name,
			 efi_variable_confirm_fn confirm, void *userdata)
{
	return efi_protect_del_variable(guid, name, confirm, userdata);
}

// vim:fenc=utf-8:tw=75:noet
