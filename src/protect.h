// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * libefivar - library for the manipulation of EFI variables
 */
#pragma once

#include "efivar.h"

int efi_protect_set_variable(efi_guid_t guid, const char *name,
			     const uint8_t *data, size_t data_size,
			     uint32_t attributes, mode_t mode,
			     efi_variable_confirm_fn confirm, void *userdata);
int efi_protect_append_variable(efi_guid_t guid, const char *name,
				const uint8_t *data, size_t data_size,
				uint32_t attributes,
				efi_variable_confirm_fn confirm, void *userdata);
int efi_protect_del_variable(efi_guid_t guid, const char *name,
			     efi_variable_confirm_fn confirm, void *userdata);
