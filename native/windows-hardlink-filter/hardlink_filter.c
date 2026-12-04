#include <fltKernel.h>
#include "hardlink_policy.h"
#include "project_guard.h"

C_ASSERT(FileLinkInformation == HERMES_FILE_LINK_INFORMATION);
C_ASSERT(FileLinkInformationBypassAccessCheck == HERMES_FILE_LINK_INFORMATION_BYPASS_ACCESS_CHECK);
C_ASSERT(FileLinkInformationEx == HERMES_FILE_LINK_INFORMATION_EX);
C_ASSERT(FileLinkInformationExBypassAccessCheck == HERMES_FILE_LINK_INFORMATION_EX_BYPASS_ACCESS_CHECK);

/* FltGetVolumeGuidName returns the kernel spelling, without a trailing slash. */
#define HERMES_VOLUME_GUID_CHARS 48
static const UNICODE_STRING VolumePrefix = RTL_CONSTANT_STRING(L"\\??\\Volume{");
static WCHAR LabVolumeBuffer[HERMES_VOLUME_GUID_CHARS + 1];
static UNICODE_STRING LabVolume;
static PFLT_FILTER Filter;

DRIVER_INITIALIZE DriverEntry;

static BOOLEAN
IsVolumeGuid(_In_ const UNICODE_STRING *name)
{
    USHORT prefixChars = VolumePrefix.Length / sizeof(WCHAR);

    if (name->Length != HERMES_VOLUME_GUID_CHARS * sizeof(WCHAR) ||
        !RtlPrefixUnicodeString(&VolumePrefix, name, TRUE) ||
        name->Buffer[HERMES_VOLUME_GUID_CHARS - 1] != L'}') {
        return FALSE;
    }
    for (USHORT index = 0; index < 36; ++index) {
        WCHAR c = name->Buffer[prefixChars + index];
        if (index == 8 || index == 13 || index == 18 || index == 23) {
            if (c != L'-') {
                return FALSE;
            }
        } else if (!((c >= L'0' && c <= L'9') ||
                     (c >= L'a' && c <= L'f') ||
                     (c >= L'A' && c <= L'F'))) {
            return FALSE;
        }
    }
    return TRUE;
}

static NTSTATUS
ReadLabVolume(_In_ PUNICODE_STRING registryPath)
{
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING parametersName = RTL_CONSTANT_STRING(L"Parameters");
    UNICODE_STRING valueName = RTL_CONSTANT_STRING(L"LabVolumeGuid");
    HANDLE serviceKey, key;
    ULONG required;
    union {
        KEY_VALUE_PARTIAL_INFORMATION value;
        UCHAR bytes[FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data) + sizeof(LabVolumeBuffer)];
    } result;
    NTSTATUS status;

    InitializeObjectAttributes(&attributes, registryPath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwOpenKey(&serviceKey, KEY_READ, &attributes);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    InitializeObjectAttributes(&attributes, &parametersName,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, serviceKey, NULL);
    status = ZwOpenKey(&key, KEY_QUERY_VALUE, &attributes);
    ZwClose(serviceKey);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = ZwQueryValueKey(key, &valueName,
        KeyValuePartialInformation, &result, sizeof(result), &required);
    if (NT_SUCCESS(status)) {
        status = HermesReadProjects(key);
    }
    ZwClose(key);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (result.value.Type != REG_SZ || result.value.DataLength != sizeof(LabVolumeBuffer) ||
        required < FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data) + sizeof(LabVolumeBuffer)) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlCopyMemory(LabVolumeBuffer, result.value.Data, sizeof(LabVolumeBuffer));
    if (LabVolumeBuffer[HERMES_VOLUME_GUID_CHARS] != L'\0') {
        return STATUS_INVALID_PARAMETER;
    }
    LabVolume.Buffer = LabVolumeBuffer;
    LabVolume.Length = HERMES_VOLUME_GUID_CHARS * sizeof(WCHAR);
    LabVolume.MaximumLength = sizeof(LabVolumeBuffer);
    return IsVolumeGuid(&LabVolume) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

static NTSTATUS
AttachLabVolume(_In_ PCFLT_RELATED_OBJECTS objects, _In_ FLT_INSTANCE_SETUP_FLAGS flags,
    _In_ DEVICE_TYPE deviceType, _In_ FLT_FILESYSTEM_TYPE fileSystem)
{
    WCHAR nameBuffer[HERMES_VOLUME_GUID_CHARS + 1];
    UNICODE_STRING volumeName = {0, sizeof(nameBuffer), nameBuffer};
    NTSTATUS status;

    const BOOLEAN guarded = HermesProjectsConfigured();
    const FLT_INSTANCE_SETUP_FLAGS required = guarded ?
        FLTFL_INSTANCE_SETUP_NEWLY_MOUNTED_VOLUME : FLTFL_INSTANCE_SETUP_MANUAL_ATTACHMENT;
    if ((flags & required) == 0 || (flags & FLTFL_INSTANCE_SETUP_DETACHED_VOLUME) != 0 ||
        deviceType != FILE_DEVICE_DISK_FILE_SYSTEM || fileSystem != FLT_FSTYPE_NTFS) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }
    status = FltGetVolumeGuidName(objects->Volume, &volumeName, NULL);
    if (!NT_SUCCESS(status) || !RtlEqualUnicodeString(&LabVolume, &volumeName, TRUE)) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }
    return (!guarded || HermesStartProjectInstance()) ? STATUS_SUCCESS : STATUS_FLT_DO_NOT_ATTACH;
}

static FLT_PREOP_CALLBACK_STATUS
Deny(_Inout_ PFLT_CALLBACK_DATA data)
{
    if (FLT_IS_FASTIO_OPERATION(data)) {
        return FLT_PREOP_DISALLOW_FASTIO;
    }
    data->IoStatus.Status = STATUS_ACCESS_DENIED;
    data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

static FLT_PREOP_CALLBACK_STATUS
CheckSetInformation(_Inout_ PFLT_CALLBACK_DATA data, _In_ PCFLT_RELATED_OBJECTS objects,
    _Flt_CompletionContext_Outptr_ PVOID *completionContext)
{
    const FILE_INFORMATION_CLASS type = data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    *completionContext = NULL;
    if (HermesBlocksFileInformation(type)) {
        return Deny(data);
    }
    if (!HermesProjectsConfigured()) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    switch (type) {
    case FileRenameInformation:
    case FileRenameInformationBypassAccessCheck:
    case FileRenameInformationEx:
    case FileRenameInformationExBypassAccessCheck:
        if (FLT_IS_FASTIO_OPERATION(data) || !HermesAllowsRename(data, objects)) {
            return Deny(data);
        }
        break;
    case FileDispositionInformation:
    case FileDispositionInformationEx:
        if (!HermesAllowsBoundaryRemoval(data)) {
            return Deny(data);
        }
        break;
    case FileShortNameInformation:
        return Deny(data);
    default:
        break;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS
CheckCreate(_Inout_ PFLT_CALLBACK_DATA data, _In_ PCFLT_RELATED_OBJECTS objects,
    _Flt_CompletionContext_Outptr_ PVOID *completionContext)
{
    UNREFERENCED_PARAMETER(objects);
    *completionContext = NULL;
    if (HermesProjectsConfigured()) {
        if (HermesDeniesRevokedOpen(data) ||
            ((data->Iopb->Parameters.Create.Options & FILE_DELETE_ON_CLOSE) != 0 &&
             !HermesAllowsBoundaryRemoval(data))) {
            return Deny(data);
        }
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS
CheckReparse(_Inout_ PFLT_CALLBACK_DATA data, _In_ PCFLT_RELATED_OBJECTS objects,
    _Flt_CompletionContext_Outptr_ PVOID *completionContext)
{
    UNREFERENCED_PARAMETER(objects);
    *completionContext = NULL;
    if (HermesProjectsConfigured() && data->Iopb->MinorFunction == IRP_MN_USER_FS_REQUEST) {
        switch (data->Iopb->Parameters.FileSystemControl.Common.FsControlCode) {
        case FSCTL_DISMOUNT_VOLUME:
            HermesRevokeProjects();
            break;
        case FSCTL_SET_REPARSE_POINT:
        case FSCTL_SET_REPARSE_POINT_EX:
        case FSCTL_DELETE_REPARSE_POINT:
            return Deny(data);
        default:
            break;
        }
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS
CheckRemoval(_Inout_ PFLT_CALLBACK_DATA data, _In_ PCFLT_RELATED_OBJECTS objects,
    _Flt_CompletionContext_Outptr_ PVOID *completionContext)
{
    UNREFERENCED_PARAMETER(objects);
    *completionContext = NULL;
    if (data->Iopb->MinorFunction == IRP_MN_SURPRISE_REMOVAL ||
        data->Iopb->MinorFunction == IRP_MN_REMOVE_DEVICE) {
        HermesRevokeProjects();
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static VOID
InstanceStopping(_In_ PCFLT_RELATED_OBJECTS objects, _In_ FLT_INSTANCE_TEARDOWN_FLAGS flags)
{
    UNREFERENCED_PARAMETER(objects);
    UNREFERENCED_PARAMETER(flags);
    HermesRevokeProjects();
}

static NTSTATUS
UnloadLabFilter(_In_ FLT_FILTER_UNLOAD_FLAGS flags)
{
    if (!HermesBeginUnload((flags & FLTFL_FILTER_UNLOAD_MANDATORY) != 0)) {
        return STATUS_FLT_DO_NOT_DETACH;
    }
    HermesCloseProjectPort();
    FltUnregisterFilter(Filter);
    return STATUS_SUCCESS;
}

static const FLT_OPERATION_REGISTRATION Operations[] = {
    { IRP_MJ_CREATE, 0, CheckCreate, NULL },
    { IRP_MJ_SET_INFORMATION, 0, CheckSetInformation, NULL },
    { IRP_MJ_FILE_SYSTEM_CONTROL, 0, CheckReparse, NULL },
    { IRP_MJ_PNP, 0, CheckRemoval, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION Registration = {
    .Size = sizeof(FLT_REGISTRATION),
    .Version = FLT_REGISTRATION_VERSION,
    .Flags = FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP,
    .OperationRegistration = Operations,
    .FilterUnloadCallback = UnloadLabFilter,
    .InstanceSetupCallback = AttachLabVolume,
    .InstanceTeardownStartCallback = InstanceStopping,
};

NTSTATUS
DriverEntry(_In_ PDRIVER_OBJECT driver, _In_ PUNICODE_STRING registryPath)
{
    RTL_OSVERSIONINFOW version = { .dwOSVersionInfoSize = sizeof(version) };
    NTSTATUS status = RtlGetVersion(&version);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (version.dwBuildNumber < 26100) {
        return STATUS_NOT_SUPPORTED;
    }

    status = ReadLabVolume(registryPath);
    if (!NT_SUCCESS(status)) {
        return status;
    }
#ifdef HERMES_REQUIRE_PROJECT_GUARD
    if (!HermesProjectsConfigured()) {
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }
#endif
    status = FltRegisterFilter(driver, &Registration, &Filter);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = HermesOpenProjectPort(Filter, &LabVolume);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(Filter);
        return status;
    }
    status = FltStartFiltering(Filter);
    if (!NT_SUCCESS(status)) {
        HermesCloseProjectPort();
        FltUnregisterFilter(Filter);
    }
    return status;
}
