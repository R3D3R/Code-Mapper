<ul>
@foreach ($rows as $row)
  <li>{{ $row->title }} {!! $row->body !!}</li>
@endforeach
</ul>
