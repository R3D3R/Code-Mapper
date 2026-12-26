<%
Dim conn
Set conn = Server.CreateObject("ADODB.Connection")

Function GetUser(id)
  Dim rs
  Set rs = conn.Execute("SELECT name FROM users WHERE id = " & id)
  GetUser = rs("name")
End Function

Sub CheckLogin()
  If Session("uid") = "" Then Response.Redirect "/login.asp"
End Sub
%>
