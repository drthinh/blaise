{
  Blaise - An Object Pascal Compiler
  Copyright (c) 2026 Graeme Geldenhuys
  SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
  Licensed under the Apache License v2.0 with Runtime Library Exception.
  See LICENSE file in the project root for full license terms.
}

unit cp.test.nativeopt;

{ Assembly-level tests for the NATIVE x86-64 backend's local code-quality
  optimisations: trivial-RHS binary operands (no push/pop bracket, immediate
  forms), fused compare-and-branch conditions, small-constant materialisation
  without movabsq, and the adjacent push/pop peephole.

  These pin the *shape* of the emitted assembly for the hot integer paths that
  dominated the native-vs-QBE runtime gap (see perf-optimisation-results.txt).
  Behavioural correctness is covered by the e2e suite; these tests exist so a
  regression back to the stack-machine idiom is caught at unit-test speed. }

interface

uses
  Classes, SysUtils, blaise.testing, uStrCompat,
  uLexer, uParser, uAST, uSymbolTable, uSemantic,
  blaise.codegen.native, blaise.codegen.native.x86_64.opt,
  blaise.codegen.target, cp.test.targets, uDebugFacts, cp.test.harness;

type
  TNativeOptTests = class(TTestCase)
  private
    function FuncRegion(const AAsm, AName: string): string;
  published
    { Result := N - 1 with a literal RHS: the subtraction must use an
      immediate (subq $1) and the function body must not contain a
      push/pop expression bracket. }
    procedure TestLiteralRhs_ImmediateForm_NoPushPop;
    { Result := A + B with a plain local RHS: RHS is loaded straight into
      the scratch register — no push/pop bracket. }
    procedure TestVarRhs_LoadsRcx_NoPushPop;
    { if N < 2: the condition compares against an immediate and branches
      with a conditional jump — no setcc/movzbl/test materialisation. }
    procedure TestCompareBranch_Fused_ImmediateCmp;
    { Small non-negative constants materialise via movl (zero-extending),
      not a 10-byte movabsq. }
    procedure TestSmallConstant_NoMovabsq;
    { A one-argument call stages its argument with a direct register move,
      not an adjacent pushq/popq pair. }
    procedure TestSingleArgCall_PushPopFused;
    { Interface method with 6 params (Self + 6 args = 7 integer slots): the
      itab-dispatch lowering must spill the overflow slot to the stack.  It
      used to raise "register index 6 out of range" instead of generating. }
    procedure TestInterfaceCall_SevenSlots_Generates;
    { Same overflow through the implicit-Self path of a FLOAT-returning
      6-arg method call (EmitExprToXmm0's embedded call lowering). }
    procedure TestImplicitSelfFloatCall_SevenSlots_Generates;
    { Float arg through itab dispatch: pushed as an 8-byte xmm bit pattern
      and loaded into %xmm0 at the call — never an integer register.  Used
      to fail codegen outright (no float classification at itab sites). }
    procedure TestInterfaceCall_FloatArg_RoutesToXmm;
    procedure TestBBOpt_RedundantLoadAndDSE;
    procedure TestBBOpt_ArcNilAndPairElision;
    procedure TestBBOpt_JumpThreadingAndUnreachable;
    procedure TestBBOpt_PreservesAddrTakenAndFlags;
    procedure TestBBOpt_BranchInversionAndFieldFold;
    procedure TestBBOpt_CmpZeroToTestAndStackForward;
  end;

implementation

const
  LF = #10;

function TNativeOptTests.FuncRegion(const AAsm, AName: string): string;
var
  StartP, EndP: Int;
begin
  StartP := Pos(AName + ':', AAsm);
  AssertTrue('function ' + AName + ' present in asm', StartP >= 0);
  EndP := StrPos('.type ' + AName, StrCopyTail(AAsm, StartP));
  AssertTrue('function ' + AName + ' closed', EndP >= 0);
  Result := StrCopyFrom(AAsm, StartP, EndP);
end;

procedure TNativeOptTests.TestLiteralRhs_ImmediateForm_NoPushPop;
const
  Src = '''
      program P;
      function Sub1(N: Int): Int64;
      begin
        Result := N - 1
      end;
      begin
        WriteLn(Sub1(5))
      end.
      ''';
var
  Region: string;
begin
  Region := FuncRegion(GenAsm(Src, TargetX86_64), 'Sub1');
  AssertTrue('literal RHS folds to an immediate subtract',
    Pos(#9'subq $1, %rax', Region) >= 0);
  AssertTrue('no push/pop expression bracket in body',
    Pos(#9'pushq %rax', Region) < 0);
  AssertTrue('no movabsq materialisation of the literal',
    Pos('movabsq', Region) < 0);
end;

procedure TNativeOptTests.TestVarRhs_LoadsRcx_NoPushPop;
const
  Src = '''
      program P;
      function Add2(A, B: Int): Int64;
      begin
        Result := A + B
      end;
      begin
        WriteLn(Add2(2, 3))
      end.
      ''';
var
  Region: string;
begin
  Region := FuncRegion(GenAsm(Src, TargetX86_64), 'Add2');
  AssertTrue('plain-local RHS loads straight into %rcx',
    Pos(', %rcx', Region) >= 0);
  AssertTrue('no push/pop expression bracket in body',
    Pos(#9'pushq %rax', Region) < 0);
  AssertTrue('operands combine with a register add',
    Pos(#9'addq %rcx, %rax', Region) >= 0);
end;

procedure TNativeOptTests.TestCompareBranch_Fused_ImmediateCmp;
const
  Src = '''
      program P;
      function Classify(N: Int32): Int64;
      begin
        if N < 2 then
          Result := 1
        else
          Result := 0
      end;
      begin
        WriteLn(Classify(7))
      end.
      ''';
var
  Region: string;
begin
  Region := FuncRegion(GenAsm(Src, TargetX86_64), 'Classify');
  AssertTrue('condition compares against an immediate',
    Pos(#9'cmpl $2, %eax', Region) >= 0);
  AssertTrue('condition branches directly with jl/jge',
    (Pos(#9'jl ', Region) >= 0) or (Pos(#9'jge ', Region) >= 0));
  AssertTrue('no setcc materialisation of the condition',
    Pos(#9'setl %al', Region) < 0);
  AssertTrue('no test of a materialised boolean',
    Pos(#9'testq %rax, %rax', Region) < 0);
end;

procedure TNativeOptTests.TestSmallConstant_NoMovabsq;
const
  Src = '''
      program P;
      function Five: Int64;
      begin
        Result := 5
      end;
      begin
        WriteLn(Five())
      end.
      ''';
var
  Region: string;
begin
  Region := FuncRegion(GenAsm(Src, TargetX86_64), 'Five');
  AssertTrue('small constant loads via movl (zero-extends to 64-bit)',
    Pos(#9'movl $5, %eax', Region) >= 0);
  AssertTrue('no movabsq for an imm32-range constant',
    Pos('movabsq', Region) < 0);
end;

procedure TNativeOptTests.TestSingleArgCall_PushPopFused;
const
  Src = '''
      program P;
      function Twice(N: Int): Int64;
      begin
        Result := N * 2
      end;
      var X: Int;
      begin
        X := 3;
        WriteLn(Twice(X + 1))
      end.
      ''';
var
  Region: string;
begin
  Region := FuncRegion(GenAsm(Src, TargetX86_64), 'main');
  AssertTrue('argument staged with a direct move',
    Pos(#9'movq %rax, %rdi', Region) >= 0);
  AssertTrue('no adjacent pushq/popq pair survives the peephole',
    Pos(#9'pushq %rax' + LF + #9'popq %rdi', Region) < 0);
end;

procedure TNativeOptTests.TestInterfaceCall_SevenSlots_Generates;
const
  Src = '''
      program P;
      type
        ISink = interface
          function Take(const AName: string; AA, AB, AC, AD, AE: Int): Int;
        end;
        TSink = class(TObject, ISink)
        public
          function Take(const AName: string; AA, AB, AC, AD, AE: Int): Int;
        end;
      function TSink.Take(const AName: string; AA, AB, AC, AD, AE: Int): Int;
      begin
        Result := AA + AB + AC + AD + AE
      end;
      var S: ISink;
      begin
        S := TSink.Create();
        WriteLn(S.Take('abc', 1, 2, 3, 4, 5))
      end.
      ''';
var
  Asm_: string;
begin
  { Red state raised ENativeCodeGenError ("register index 6 out of range")
    from the itab-dispatch pop loop; generating at all is the regression
    guard, the itab call shape pins that the dispatch path was taken. }
  Asm_ := GenAsm(Src, TargetX86_64);
  AssertTrue('itab dispatch emitted', Pos(#9'callq *%r11', Asm_) >= 0);
end;

procedure TNativeOptTests.TestImplicitSelfFloatCall_SevenSlots_Generates;
const
  Src = '''
      program P;
      type
        TCalc = class
        public
          function Mix(AA, AB, AC, AD, AE, AF: Int): Float64;
          function Run: Float64;
        end;
      function TCalc.Mix(AA, AB, AC, AD, AE, AF: Int): Float64;
      begin
        Result := AA + AB + AC + AD + AE + AF
      end;
      function TCalc.Run: Float64;
      begin
        { implicit-Self call in float expression position: lowered by
          EmitExprToXmm0's embedded method-call path }
        Result := Mix(1, 2, 3, 4, 5, 6) * 2.0
      end;
      var C: TCalc;
      begin
        C := TCalc.Create();
        WriteLn(C.Run() > 41.0)
      end.
      ''';
begin
  { Generating without ENativeCodeGenError is the regression guard. }
  AssertTrue('program generates', Length(GenAsm(Src, TargetX86_64)) > 0);
end;

procedure TNativeOptTests.TestInterfaceCall_FloatArg_RoutesToXmm;
const
  Src = '''
      program P;
      type
        IM = interface
          function Mix(A: Int; X: Float64; B: Int): Int;
        end;
        TM = class(TObject, IM)
        public
          function Mix(A: Int; X: Float64; B: Int): Int;
        end;
      function TM.Mix(A: Int; X: Float64; B: Int): Int;
      begin
        Result := A + B
      end;
      var M: IM;
      begin
        M := TM.Create();
        WriteLn(M.Mix(7, 2.5, 9))
      end.
      ''';
var
  Asm_: string;
begin
  Asm_ := GenAsm(Src, TargetX86_64);
  AssertTrue('itab dispatch emitted', Pos(#9'callq *%r11', Asm_) >= 0);
  AssertTrue('float slot loads into an xmm register',
    Pos(#9'movsd 0(%rsp), %xmm0', Asm_) >= 0);
end;

procedure TNativeOptTests.TestBBOpt_RedundantLoadAndDSE;
var
  Input, Opt: string;
begin
  Input :=
    'F:' + LF +
    #9'movq $0, -8(%rbp)' + LF +
    #9'movq $0, -8(%rbp)' + LF +
    #9'movq %rax, -8(%rbp)' + LF +
    #9'movq -8(%rbp), %rcx' + LF +
    #9'movq %rcx, %rdx' + LF +
    #9'ret' + LF;
  Opt := OptimizeX86_64FunctionAsm(Input);
  { First zero-store eliminated by DSE, duplicate zero-store dropped,
    and reload from -8(%rbp) into %rcx forwarded to register %rax -> %rcx. }
  AssertTrue('dead zero store eliminated', Pos('movq $0, -8(%rbp)', Opt) < 0);
  AssertTrue('reload forwarded via register', Pos(#9'movq %rax, %rcx', Opt) >= 0);
  AssertTrue('memory reload dropped', Pos(#9'movq -8(%rbp), %rcx', Opt) < 0);
end;

procedure TNativeOptTests.TestBBOpt_ArcNilAndPairElision;
var
  Input, Opt: string;
begin
  Input :=
    'G:' + LF +
    #9'movq $0, -8(%rbp)' + LF +
    #9'movq -8(%rbp), %rdi' + LF +
    #9'callq _StringRelease' + LF +
    #9'movq %rbx, %rdi' + LF +
    #9'callq _ClassAddRef' + LF +
    #9'movq %rbx, %rdi' + LF +
    #9'callq _ClassRelease' + LF +
    #9'ret' + LF;
  Opt := OptimizeX86_64FunctionAsm(Input);
  AssertTrue('nil release call elided', Pos('callq _StringRelease', Opt) < 0);
  AssertTrue('immediate AddRef cancelled', Pos('callq _ClassAddRef', Opt) < 0);
  AssertTrue('immediate Release cancelled', Pos('callq _ClassRelease', Opt) < 0);
end;

procedure TNativeOptTests.TestBBOpt_JumpThreadingAndUnreachable;
var
  Input, Opt: string;
begin
  Input :=
    'H:' + LF +
    #9'je .L1' + LF +
    #9'jmp .L2' + LF +
    #9'movq $1, %rax' + LF +
    '.L2:' + LF +
    #9'nop' + LF +
    #9'ret' + LF +
    '.L1:' + LF +
    #9'jmp .L3' + LF +
    '.L3:' + LF +
    #9'ret' + LF;
  Opt := OptimizeX86_64FunctionAsm(Input);
  AssertTrue('conditional jump threaded through .L1 to .L3',
    Pos(#9'je .L3', Opt) >= 0);
  AssertTrue('fallthrough jmp .L2 before .L2 removed',
    Pos(#9'jmp .L2', Opt) < 0);
  AssertTrue('unreachable mov after jmp removed',
    Pos('movq $1, %rax', Opt) < 0);
end;

procedure TNativeOptTests.TestBBOpt_PreservesAddrTakenAndFlags;
var
  Input, Opt: string;
begin
  Input :=
    'K:' + LF +
    #9'leaq -16(%rbp), %rsi' + LF +
    #9'movq $0, -16(%rbp)' + LF +
    #9'movq $0, -16(%rbp)' + LF +
    #9'cmpl $0, %ecx' + LF +
    #9'movq $0, %rax' + LF +
    #9'je .Ldone' + LF +
    '.Ldone:' + LF +
    #9'ret' + LF;
  Opt := OptimizeX86_64FunctionAsm(Input);
  { Addr-taken slot -16(%rbp) must NEVER have DSE or slot-cache applied }
  AssertTrue('addr-taken slot preserved',
    Pos(#9'movq $0, -16(%rbp)' + LF + #9'movq $0, -16(%rbp)', Opt) >= 0);
  { movq $0, %rax right before je must NOT become xorl %eax, %eax (would clobber ZF!) }
  AssertTrue('EFLAGS before je preserved (no xorl)',
    Pos(#9'xorl %eax, %eax', Opt) < 0);
end;

procedure TNativeOptTests.TestBBOpt_BranchInversionAndFieldFold;
var
  Input, Opt: string;
begin
  Input :=
    'M:' + LF +
    #9'cmpl $1, %eax' + LF +
    #9'je .Lthen1' + LF +
    #9'jmp .Lelse1' + LF +
    '.Lthen1:' + LF +
    #9'movq %rdi, %rcx' + LF +
    #9'addq $16, %rcx' + LF +
    #9'movq (%rcx), %rcx' + LF +
    #9'ret' + LF +
    '.Lelse1:' + LF +
    #9'ret' + LF;
  Opt := OptimizeX86_64FunctionAsm(Input);
  AssertTrue('conditional branch inverted to jne .Lelse1',
    Pos(#9'jne .Lelse1', Opt) >= 0);
  AssertTrue('redundant jmp .Lelse1 removed',
    Pos(#9'jmp .Lelse1', Opt) < 0);
  AssertTrue('field offset folded into movq 16(%rcx), %rcx',
    Pos(#9'movq 16(%rcx), %rcx', Opt) >= 0);
  AssertTrue('addq $16 removed',
    Pos('addq $16, %rcx', Opt) < 0);
end;

procedure TNativeOptTests.TestBBOpt_CmpZeroToTestAndStackForward;
var
  Input, Opt: string;
begin
  Input :=
    'N:' + LF +
    #9'movq %rax, 32(%rsp)' + LF +
    #9'movq 32(%rsp), %rcx' + LF +
    #9'cmpq $0, %rcx' + LF +
    #9'je .Lzero' + LF +
    #9'movl $1, %eax' + LF +
    '.Lzero:' + LF +
    #9'ret' + LF;
  Opt := OptimizeX86_64FunctionAsm(Input);
  AssertTrue('Win64 stack staging forwarded to movq %rax, %rcx',
    Pos(#9'movq %rax, %rcx', Opt) >= 0);
  AssertTrue('memory reload from 32(%rsp) removed',
    Pos(#9'movq 32(%rsp), %rcx', Opt) < 0);
  AssertTrue('cmpq $0 lowered to testq %rcx, %rcx',
    Pos(#9'testq %rcx, %rcx', Opt) >= 0);
end;

initialization
  RegisterTest(TNativeOptTests);

end.
