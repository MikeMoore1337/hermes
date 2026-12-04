#pragma once

#include <fltKernel.h>

NTSTATUS HermesReadProjects(HANDLE parameters);
BOOLEAN HermesProjectsConfigured(VOID);
NTSTATUS HermesOpenProjectPort(PFLT_FILTER filter, const UNICODE_STRING *volume);
VOID HermesCloseProjectPort(VOID);
BOOLEAN HermesBeginUnload(BOOLEAN mandatory);
BOOLEAN HermesStartProjectInstance(VOID);
VOID HermesRevokeProjects(VOID);

BOOLEAN HermesAllowsRename(PFLT_CALLBACK_DATA data, PCFLT_RELATED_OBJECTS objects);
BOOLEAN HermesAllowsBoundaryRemoval(PFLT_CALLBACK_DATA data);
BOOLEAN HermesDeniesRevokedOpen(PFLT_CALLBACK_DATA data);
