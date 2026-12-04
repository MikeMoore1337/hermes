#include "project_guard.h"

#define MAX_ROOTS 16
#define MAX_PATH_CHARS 2048
#define VOLUME_CHARS 48
#define MAX_CLIENTS 16
#define GUARD_TAG 'gMrH'

typedef struct _PROJECT_CLIENT {
    PFLT_PORT Port;
    BOOLEAN Released;
} PROJECT_CLIENT;

static UNICODE_STRING Roots[MAX_ROOTS];
static WCHAR RootBuffer[8192];
static ULONG RootBytes, RootCount;
static DECLSPEC_ALIGN(4) UCHAR OwnerSid[SECURITY_MAX_SID_SIZE];
static UNICODE_STRING VolumeName;
static PFLT_FILTER GuardFilter;
static PFLT_PORT ServerPort;
static FAST_MUTEX GuardLock;
static BOOLEAN Ready, Draining, LostClient;
static volatile LONG Validated, Quarantine;
static ULONG ClientCount;

static NTSTATUS
ReadValue(HANDLE key, PCWSTR name, ULONG type, PVOID output, ULONG capacity, PULONG size)
{
    UNICODE_STRING value;
    const ULONG header = FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data);
    PKEY_VALUE_PARTIAL_INFORMATION info;
    ULONG required;
    NTSTATUS status;

    RtlInitUnicodeString(&value, name);
    info = ExAllocatePool2(POOL_FLAG_PAGED, header + capacity, GUARD_TAG);
    if (info == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = ZwQueryValueKey(key, &value, KeyValuePartialInformation, info, header + capacity, &required);
    if (NT_SUCCESS(status)) {
        if (info->Type != type || info->DataLength > capacity || required < header + info->DataLength) {
            status = STATUS_INVALID_PARAMETER;
        } else {
            RtlCopyMemory(output, info->Data, info->DataLength);
            *size = info->DataLength;
        }
    }
    ExFreePoolWithTag(info, GUARD_TAG);
    return status;
}

static BOOLEAN
Inside(const UNICODE_STRING *root, const UNICODE_STRING *path)
{
    return RtlPrefixUnicodeString(root, path, FALSE) &&
        (root->Length == path->Length || path->Buffer[root->Length / sizeof(WCHAR)] == L'\\');
}

static BOOLEAN
ValidRoot(const UNICODE_STRING *root)
{
    const USHORT count = root->Length / sizeof(WCHAR);
    USHORT start = 1;
    if (count < 2 || count > MAX_PATH_CHARS || root->Buffer[0] != L'\\') {
        return FALSE;
    }
    for (USHORT index = 1; index <= count; ++index) {
        WCHAR c = (index == count) ? L'\\' : root->Buffer[index];
        if (c == L'\\') {
            if (index == start || root->Buffer[index - 1] == L'.' ||
                root->Buffer[index - 1] == L' ') {
                return FALSE;
            }
            start = index + 1;
        } else if (c < 32 || c == L'/' || c == L':' || c == L'?' ||
                   c == L'*' || c == L'"' || c == L'<' || c == L'>' || c == L'|') {
            return FALSE;
        }
    }
    return TRUE;
}

NTSTATUS
HermesReadProjects(HANDLE parameters)
{
    ULONG chars, cursor = 0, sidBytes = 0;
    NTSTATUS status = ReadValue(parameters, L"GuardedRoots", REG_MULTI_SZ,
        RootBuffer, sizeof(RootBuffer), &RootBytes);
    if (status == STATUS_OBJECT_NAME_NOT_FOUND) {
        return STATUS_SUCCESS;
    }
    if (!NT_SUCCESS(status)) {
        return status;
    }
    chars = RootBytes / sizeof(WCHAR);
    if ((RootBytes % sizeof(WCHAR)) != 0 || chars < 4 ||
        RootBuffer[chars - 1] != L'\0' || RootBuffer[chars - 2] != L'\0') {
        return STATUS_INVALID_PARAMETER;
    }
    while (cursor < chars - 1 && RootCount < MAX_ROOTS) {
        ULONG start = cursor;
        UNICODE_STRING root;
        while (RootBuffer[cursor] != L'\0') {
            ++cursor;
        }
        if (cursor - start > MAX_PATH_CHARS) {
            return STATUS_INVALID_PARAMETER;
        }
        root.Buffer = RootBuffer + start;
        root.Length = (USHORT)((cursor - start) * sizeof(WCHAR));
        root.MaximumLength = root.Length;
        if (!ValidRoot(&root)) {
            return STATUS_INVALID_PARAMETER;
        }
        for (ULONG index = 0; index < RootCount; ++index) {
            if (Inside(Roots + index, &root) || Inside(&root, Roots + index)) {
                return STATUS_INVALID_PARAMETER;
            }
        }
        Roots[RootCount++] = root;
        ++cursor;
    }
    if (cursor != chars - 1 || RootCount == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    status = ReadValue(parameters, L"GuardOwnerSid", REG_BINARY, OwnerSid, sizeof(OwnerSid), &sidBytes);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (sidBytes < (ULONG)FIELD_OFFSET(SID, SubAuthority) || !RtlValidSid(OwnerSid) ||
        RtlLengthSid(OwnerSid) != sidBytes) {
        return STATUS_INVALID_SID;
    }
    return STATUS_SUCCESS;
}

BOOLEAN
HermesProjectsConfigured(VOID)
{
    return RootCount != 0;
}

static NTSTATUS
ConnectProject(PFLT_PORT port, PVOID cookie, PVOID data, ULONG size, PVOID *result)
{
    PROJECT_CLIENT *client;
    UNREFERENCED_PARAMETER(cookie);
    UNREFERENCED_PARAMETER(data);
    if (size != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    client = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*client), GUARD_TAG);
    if (client == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    ExAcquireFastMutex(&GuardLock);
    if (!Ready || Draining || ClientCount >= MAX_CLIENTS) {
        ExReleaseFastMutex(&GuardLock);
        ExFreePoolWithTag(client, GUARD_TAG);
        return STATUS_DEVICE_NOT_READY;
    }
    ++ClientCount;
    ExReleaseFastMutex(&GuardLock);
    client->Port = port;
    *result = client;
    return STATUS_SUCCESS;
}

static VOID
DisconnectProject(PVOID cookie)
{
    PROJECT_CLIENT *client = cookie;
    ExAcquireFastMutex(&GuardLock);
    --ClientCount;
    if (!client->Released) {
        LostClient = TRUE;
        Ready = FALSE;
    }
    ExReleaseFastMutex(&GuardLock);
    FltCloseClientPort(GuardFilter, &client->Port);
    ExFreePoolWithTag(client, GUARD_TAG);
}

/* Message 1 returns the protected volume and exact namespace list.
   Message 2 releases an empty job. Message 3 checks ongoing protection.
   The trusted worker sends message 4 after a complete initial scan and
   message 5 if its mount disappears while the port remains open. */
static NTSTATUS
ProjectMessage(PVOID cookie, PVOID input, ULONG inputBytes, PVOID output,
    ULONG outputBytes, PULONG returnedBytes)
{
    PROJECT_CLIENT *client = cookie;
    UCHAR command;
    BOOLEAN ready;
    const ULONG required = VOLUME_CHARS * sizeof(WCHAR) + RootBytes;
    *returnedBytes = 0;
    if (input == NULL || inputBytes != sizeof(command)) {
        return STATUS_INVALID_PARAMETER;
    }
    __try {
        RtlCopyMemory(&command, input, sizeof(command));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    ExAcquireFastMutex(&GuardLock);
    if (command == 2 && !client->Released) {
        client->Released = TRUE;
        ExReleaseFastMutex(&GuardLock);
        return STATUS_SUCCESS;
    }
    if (command == 5 && !client->Released) {
        InterlockedExchange(&Quarantine, 1);
        Ready = FALSE;
        Draining = TRUE;
        ExReleaseFastMutex(&GuardLock);
        return STATUS_SUCCESS;
    }
    ready = Ready && !Draining && !client->Released;
    if (command == 4 && ready) {
        InterlockedExchange(&Validated, 1);
    }
    ExReleaseFastMutex(&GuardLock);
    if (!ready) {
        return STATUS_DEVICE_NOT_READY;
    }
    if (command == 3 || command == 4) {
        return STATUS_SUCCESS;
    }
    if (command != 1) {
        return STATUS_INVALID_PARAMETER;
    }
    if (output == NULL || outputBytes < required) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    __try {
        RtlCopyMemory(output, VolumeName.Buffer, VolumeName.Length);
        RtlCopyMemory((PUCHAR)output + VolumeName.Length, RootBuffer, RootBytes);
        *returnedBytes = required;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    return STATUS_SUCCESS;
}

NTSTATUS
HermesOpenProjectPort(PFLT_FILTER filter, const UNICODE_STRING *volume)
{
    SECURITY_DESCRIPTOR descriptor;
    ACL *acl;
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\HermesProjectGuardV1");
    const ULONG size = sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + sizeof(OwnerSid);
    NTSTATUS status;

    if (!HermesProjectsConfigured()) {
        return STATUS_SUCCESS;
    }
    GuardFilter = filter;
    VolumeName = *volume;
    ExInitializeFastMutex(&GuardLock);
    acl = ExAllocatePool2(POOL_FLAG_PAGED, size, GUARD_TAG);
    if (acl == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = RtlCreateAcl(acl, size, ACL_REVISION);
    if (NT_SUCCESS(status)) {
        status = RtlAddAccessAllowedAce(acl, ACL_REVISION, FLT_PORT_ALL_ACCESS, OwnerSid);
    }
    if (NT_SUCCESS(status)) {
        status = RtlCreateSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION);
    }
    if (NT_SUCCESS(status)) {
        status = RtlSetDaclSecurityDescriptor(&descriptor, TRUE, acl, FALSE);
    }
    if (NT_SUCCESS(status)) {
        InitializeObjectAttributes(&attributes, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
            NULL, &descriptor);
        status = FltCreateCommunicationPort(filter, &ServerPort, &attributes, NULL,
            ConnectProject, DisconnectProject, ProjectMessage, MAX_CLIENTS);
    }
    ExFreePoolWithTag(acl, GUARD_TAG);
    return status;
}

VOID
HermesCloseProjectPort(VOID)
{
    if (ServerPort != NULL) {
        FltCloseCommunicationPort(ServerPort);
        ServerPort = NULL;
    }
}

BOOLEAN
HermesBeginUnload(BOOLEAN mandatory)
{
    BOOLEAN allow;
    if (!HermesProjectsConfigured()) {
        return TRUE;
    }
    ExAcquireFastMutex(&GuardLock);
    Ready = FALSE;
    Draining = TRUE;
    /* A lost client cannot attest that all descendants are gone. */
    allow = ClientCount == 0 && !LostClient;
    ExReleaseFastMutex(&GuardLock);
    return allow || mandatory;
}

BOOLEAN
HermesStartProjectInstance(VOID)
{
    BOOLEAN started = FALSE;
    ExAcquireFastMutex(&GuardLock);
    if (!Ready && !Draining) {
        Ready = TRUE;
        started = TRUE;
    } else if (InterlockedCompareExchange(&Quarantine, 0, 0) != 0) {
        /* Reattach on a rapid remount, but refuse protected opens until a
           fresh load and admission. Old leases stay revoked. */
        started = TRUE;
    }
    ExReleaseFastMutex(&GuardLock);
    return started;
}

VOID
HermesRevokeProjects(VOID)
{
    if (HermesProjectsConfigured()) {
        ExAcquireFastMutex(&GuardLock);
        InterlockedExchange(&Quarantine, 1);
        Ready = FALSE;
        Draining = TRUE;
        ExReleaseFastMutex(&GuardLock);
    }
}

static BOOLEAN
RelativeName(PFLT_FILE_NAME_INFORMATION info, UNICODE_STRING *path)
{
    if (!NT_SUCCESS(FltParseFileNameInformation(info)) ||
        info->Volume.Length >= info->Name.Length ||
        info->Name.Buffer[info->Volume.Length / sizeof(WCHAR)] != L'\\') {
        return FALSE;
    }
    *path = info->Name;
    path->Buffer += info->Volume.Length / sizeof(WCHAR);
    path->Length -= info->Volume.Length;
    path->MaximumLength = path->Length;
    return TRUE;
}

/* Root and ancestor directory names must stay bound for the next scan.
   The excluded top-level .artifacts directory belongs to the outside domain. */
static LONG
Domain(const UNICODE_STRING *path)
{
    static const UNICODE_STRING excluded = RTL_CONSTANT_STRING(L"\\.artifacts");
    for (ULONG index = 0; index < RootCount; ++index) {
        const UNICODE_STRING *root = Roots + index;
        if (Inside(path, root) || (path->Length == sizeof(WCHAR) && path->Buffer[0] == L'\\')) {
            return -1;
        }
        if (Inside(root, path)) {
            UNICODE_STRING suffix = *path;
            suffix.Buffer += root->Length / sizeof(WCHAR);
            suffix.Length -= root->Length;
            suffix.MaximumLength = suffix.Length;
            if (RtlPrefixUnicodeString(&excluded, &suffix, TRUE) &&
                (suffix.Length == excluded.Length || suffix.Buffer[excluded.Length / sizeof(WCHAR)] == L'\\')) {
                return 0;
            }
            return (LONG)index + 1;
        }
    }
    return 0;
}

BOOLEAN
HermesDeniesRevokedOpen(PFLT_CALLBACK_DATA data)
{
    PFLT_FILE_NAME_INFORMATION name;
    UNICODE_STRING relative;
    BOOLEAN deny;
    if (data->RequestorMode != UserMode || InterlockedCompareExchange(&Quarantine, 0, 0) == 0) {
        return FALSE;
    }
    if (!NT_SUCCESS(FltGetFileNameInformation(data, FLT_FILE_NAME_NORMALIZED |
            FLT_FILE_NAME_QUERY_DEFAULT, &name))) {
        return TRUE;
    }
    deny = !RelativeName(name, &relative) || Domain(&relative) != 0;
    FltReleaseFileNameInformation(name);
    return deny;
}

BOOLEAN
HermesAllowsBoundaryRemoval(PFLT_CALLBACK_DATA data)
{
    PFLT_FILE_NAME_INFORMATION name;
    UNICODE_STRING relative;
    BOOLEAN allow;
    if (!NT_SUCCESS(FltGetFileNameInformation(data, FLT_FILE_NAME_NORMALIZED |
            FLT_FILE_NAME_QUERY_DEFAULT, &name))) {
        return FALSE;
    }
    allow = RelativeName(name, &relative) && Domain(&relative) >= 0;
    FltReleaseFileNameInformation(name);
    return allow;
}

BOOLEAN
HermesAllowsRename(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objects)
{
    const FLT_PARAMETERS *parameters = &data->Iopb->Parameters;
    const FILE_RENAME_INFORMATION *rename = parameters->SetFileInformation.InfoBuffer;
    const ULONG header = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
    PFLT_FILE_NAME_INFORMATION source, destination;
    UNICODE_STRING path;
    LONG domain = -1;
    BOOLEAN allow = FALSE;
    if (rename == NULL || parameters->SetFileInformation.Length < header ||
        rename->FileNameLength == 0 || (rename->FileNameLength % sizeof(WCHAR)) != 0 ||
        rename->FileNameLength > parameters->SetFileInformation.Length - header) {
        return FALSE;
    }
    if (!NT_SUCCESS(FltGetFileNameInformation(data, FLT_FILE_NAME_NORMALIZED |
            FLT_FILE_NAME_QUERY_DEFAULT, &source))) {
        return FALSE;
    }
    if (RelativeName(source, &path)) {
        domain = Domain(&path);
    }
    /* Until the first clean scan no previously linked entry can move between
       directories of the same project and skip the directory enumeration. */
    if (domain >= 0 && (domain == 0 || InterlockedCompareExchange(&Validated, 0, 0) != 0) &&
        NT_SUCCESS(FltGetDestinationFileNameInformation(objects->Instance,
            objects->FileObject, rename->RootDirectory, (PWSTR)rename->FileName, rename->FileNameLength,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &destination))) {
        allow = RelativeName(destination, &path) && Domain(&path) == domain &&
            RtlEqualUnicodeString(&source->Volume, &destination->Volume, TRUE);
        FltReleaseFileNameInformation(destination);
    }
    FltReleaseFileNameInformation(source);
    return allow;
}
