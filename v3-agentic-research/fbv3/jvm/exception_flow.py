"""Conservative javac-tree proof that a catch body propagates its throwable."""

JAVA_MEMBERS = r'''
  static final class Propagation {
    final CompilationUnitTree unit; final Trees trees; final boolean resolved;
    static final int FALLS=0, THROWS=1, INVALID=2;
    static final Set<String> WRAPPERS=Set.of("java.lang.Exception", "java.lang.RuntimeException",
      "java.lang.IllegalStateException", "java.lang.IllegalArgumentException",
      "java.lang.UnsupportedOperationException", "java.lang.AssertionError", "java.lang.Error");
    Propagation(CompilationUnitTree unit,Trees trees,boolean resolved){this.unit=unit;this.trees=trees;this.resolved=resolved;}
    Tree unwrap(Tree value){
      while(value instanceof ParenthesizedTree || value instanceof TypeCastTree)
        value=value instanceof ParenthesizedTree p?p.getExpression():((TypeCastTree)value).getExpression();
      return value;
    }
    Element element(Tree value){TreePath path=TreePath.getPath(unit,value);return path==null?null:trees.getElement(path);}
    String owner(Element value){return value instanceof ExecutableElement method && method.getEnclosingElement() instanceof TypeElement type?type.getQualifiedName().toString():"";}
    boolean origin(Tree raw,Set<String> aliases){
      Tree value=unwrap(raw);
      if(value instanceof IdentifierTree name)return aliases.contains(name.getName().toString());
      if(value instanceof MethodInvocationTree call && call.getArguments().isEmpty()
          && call.getMethodSelect() instanceof MemberSelectTree select
          && select.getIdentifier().contentEquals("getCause") && origin(select.getExpression(),aliases)){
        String declared=resolved?owner(element(call)):"java.lang.Throwable";
        return declared.equals("java.lang.Throwable") || declared.equals("java.lang.reflect.InvocationTargetException");
      }
      if(value instanceof NewClassTree created && created.getClassBody()==null){
        List<? extends ExpressionTree> args=created.getArguments();
        if(args.isEmpty()||args.size()>2||!origin(args.get(args.size()-1),aliases))return false;
        if(args.size()==2 && !(unwrap(args.get(0)) instanceof LiteralTree))return false;
        if(resolved){
          Element member=element(created);String declared=owner(member);
          if(!WRAPPERS.contains(declared)||!(member instanceof ExecutableElement constructor))return false;
          List<? extends VariableElement> parameters=constructor.getParameters();
          if(parameters.size()!=args.size())return false;
          String last=parameters.get(parameters.size()-1).asType().toString();
          return last.equals("java.lang.Throwable") || declared.equals("java.lang.AssertionError")&&last.equals("java.lang.Object");
        }
        String name=created.getIdentifier().toString();
        return WRAPPERS.contains(name.contains(".")?name:"java.lang."+name);
      }
      return false;
    }
    int statements(List<? extends StatementTree> statements,Set<String> aliases){
      for(StatementTree statement:statements){int result=flow(statement,aliases);if(result!=FALLS)return result;}
      return FALLS;
    }
    int flow(StatementTree statement,Set<String> aliases){
      if(statement instanceof EmptyStatementTree)return FALLS;
      if(statement instanceof ThrowTree thrown)return origin(thrown.getExpression(),aliases)?THROWS:INVALID;
      if(statement instanceof BlockTree block)return statements(block.getStatements(),new HashSet<>(aliases));
      if(statement instanceof VariableTree variable){
        if(!origin(variable.getInitializer(),aliases))return INVALID;
        aliases.add(variable.getName().toString());return FALLS;
      }
      if(statement instanceof IfTree branch){
        Tree condition=unwrap(branch.getCondition());
        if(!(condition instanceof InstanceOfTree test)||!origin(test.getExpression(),aliases))return INVALID;
        Set<String> yes=new HashSet<>(aliases);
        if(test.getPattern() instanceof BindingPatternTree binding)yes.add(binding.getVariable().getName().toString());
        int left=flow(branch.getThenStatement(),yes);
        int right=branch.getElseStatement()==null?FALLS:flow(branch.getElseStatement(),new HashSet<>(aliases));
        if(left==INVALID||right==INVALID)return INVALID;
        return left==THROWS&&right==THROWS?THROWS:FALLS;
      }
      return INVALID;
    }
    boolean propagates(CatchTree node){
      // A surrounding finally may replace a pending throw. Leave those cases
      // to ordinary source-backed exception contracts rather than guessing.
      for(TreePath path=TreePath.getPath(unit,node).getParentPath();path!=null;path=path.getParentPath()){
        Tree parent=path.getLeaf();
        if(parent instanceof MethodTree || parent instanceof LambdaExpressionTree || parent instanceof ClassTree)break;
        if(parent instanceof TryTree attempt && attempt.getFinallyBlock()!=null && !attempt.getFinallyBlock().getStatements().isEmpty())return false;
      }
      return statements(node.getBlock().getStatements(),new HashSet<>(Set.of(node.getParameter().getName().toString())))==THROWS;
    }
  }
'''
