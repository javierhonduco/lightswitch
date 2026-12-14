use lazy_static::lazy_static;

// Important: Any changes to the structures below must bump the file
// version in unwind_info/persist.rs

#[repr(u8)]
#[derive(Debug, Default, Copy, Clone, PartialEq)]
pub enum CfaType {
    #[default]
    Unknown = 0,
    FramePointerOffset = 1,
    StackPointerOffset = 2,
    UnsupportedExpression = 3,
    Plt1 = 4,
    Plt2 = 5,
    DerefAndAdd = 6,
    EndFdeMarker = 7,
    UnsupportedRegisterOffset = 8,
    OffsetDidNotFit = 9,
    FramePointerDeref = 10, // CFA = *(fp + cfa_offset)
}

impl TryInto<CfaType> for u8 {
    type Error = ();

    fn try_into(self) -> Result<CfaType, ()> {
        match self {
            0 => Ok(CfaType::Unknown),
            1 => Ok(CfaType::FramePointerOffset),
            2 => Ok(CfaType::StackPointerOffset),
            3 => Ok(CfaType::UnsupportedExpression),
            4 => Ok(CfaType::Plt1),
            5 => Ok(CfaType::Plt2),
            6 => Ok(CfaType::DerefAndAdd),
            7 => Ok(CfaType::EndFdeMarker),
            8 => Ok(CfaType::UnsupportedRegisterOffset),
            9 => Ok(CfaType::OffsetDidNotFit),
            10 => Ok(CfaType::FramePointerDeref),
            _ => Err(()),
        }
    }
}

#[repr(u8)]
#[derive(Debug, Default, Copy, Clone, PartialEq)]
pub enum RbpType {
    #[default]
    Unchanged = 0,
    CfaOffset = 1,
    Register = 2,
    Expression = 3,
    UndefinedReturnAddress = 4,
    OffsetDidNotFit = 5,
    Arm64ReturnAddressLr = 6,
    Arm64ReturnAddressFrame = 7,
    Arm64ReturnAddressElsewhere = 8,
    FramePointerDeref = 9, // RBP = *(fp + rbp_offset)
}

impl TryInto<RbpType> for u8 {
    type Error = ();

    fn try_into(self) -> Result<RbpType, ()> {
        match self {
            0 => Ok(RbpType::Unchanged),
            1 => Ok(RbpType::CfaOffset),
            2 => Ok(RbpType::Register),
            3 => Ok(RbpType::Expression),
            4 => Ok(RbpType::UndefinedReturnAddress),
            5 => Ok(RbpType::OffsetDidNotFit),
            6 => Ok(RbpType::Arm64ReturnAddressLr),
            7 => Ok(RbpType::Arm64ReturnAddressFrame),
            8 => Ok(RbpType::Arm64ReturnAddressElsewhere),
            9 => Ok(RbpType::FramePointerDeref),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Default, Copy, Clone, PartialEq)]
#[repr(C, packed)]
pub struct CompactUnwindRowWire {
    pub pc: u64,
    pub cfa_type: u8,
    pub rbp_type: u8,
    pub cfa_offset: u16,
    pub rbp_offset: i16,
}

#[derive(Debug, Default, Copy, Clone, PartialEq)]
#[repr(C, packed)]
pub struct CompactUnwindRow {
    pub pc: u64,
    pub cfa_type: CfaType,
    pub rbp_type: RbpType,
    pub cfa_offset: u16,
    pub rbp_offset: i16,
}

impl TryInto<CompactUnwindRow> for CompactUnwindRowWire {
    type Error = ();

    fn try_into(self) -> Result<CompactUnwindRow, ()> {
        Ok(CompactUnwindRow {
            pc: self.pc,
            cfa_type: self.cfa_type.try_into()?,
            rbp_type: self.rbp_type.try_into()?,
            cfa_offset: self.cfa_offset,
            rbp_offset: self.rbp_offset,
        })
    }
}

impl CompactUnwindRow {
    pub fn stop_unwinding(last_addr: u64) -> CompactUnwindRow {
        CompactUnwindRow {
            pc: last_addr,
            cfa_type: CfaType::EndFdeMarker,
            ..Default::default()
        }
    }

    pub fn frame_pointer(pc: u64, is_arm64: bool) -> CompactUnwindRow {
        let rbp_type = if is_arm64 {
            RbpType::Arm64ReturnAddressFrame
        } else {
            RbpType::CfaOffset
        };

        CompactUnwindRow {
            pc,
            cfa_type: CfaType::FramePointerOffset,
            rbp_type,
            cfa_offset: 16,
            rbp_offset: -16,
        }
    }
}

lazy_static! {
    pub static ref PLT1: [u8; 11] = [
        gimli::constants::DW_OP_breg7,
        gimli::constants::DW_OP_const1u,
        gimli::constants::DW_OP_breg16,
        gimli::DwOp(0), // ?
        gimli::constants::DW_OP_lit15,
        gimli::constants::DW_OP_and,
        gimli::constants::DW_OP_lit11,
        gimli::constants::DW_OP_ge,
        gimli::constants::DW_OP_lit3,
        gimli::constants::DW_OP_shl,
        gimli::constants::DW_OP_plus,
    ].map(|a| a.0);

    pub static ref PLT2: [u8; 11] = [
        gimli::constants::DW_OP_breg7,
        gimli::constants::DW_OP_const1u,
        gimli::constants::DW_OP_breg16,
        gimli::DwOp(0), // ?
        gimli::constants::DW_OP_lit15,
        gimli::constants::DW_OP_and,
        gimli::constants::DW_OP_lit10,
        gimli::constants::DW_OP_ge,
        gimli::constants::DW_OP_lit3,
        gimli::constants::DW_OP_shl,
        gimli::constants::DW_OP_plus,
    ].map(|a| a.0);
}

// Source: https://gitlab.com/x86-psABIs/x86-64-ABI/-/jobs/artifacts/d725a372/raw/x86-64-ABI/abi.pdf?job=build
// > Figure 3.36: DWARF Register Number Mapping
pub const X86_FP: gimli::Register = gimli::Register(6); // Frame Pointer ($rbp)
pub const X86_SP: gimli::Register = gimli::Register(7); // Stack Pointer ($rsp)

// Source: https://github.com/ARM-software/abi-aa/blob/05abf4f7/aadwarf64/aadwarf64.rst#41dwarf-register-names
pub const ARM64_FP: gimli::Register = gimli::Register(29); // Frame Pointer (x29)
pub const ARM64_SP: gimli::Register = gimli::Register(31); // Stack Pointer (sp)
